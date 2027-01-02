//! The tables of `Schema.swift` read and written the way `SQLiteStorage.swift` does, for the types of the Rust messenger.
//!
//! Ownership rule when the file is shared with the iOS app (and when an iOS database is opened here): a column that the
//! Rust core does not know is never overwritten by an update of a row it does know. `contacts.verified_at`, `muted_at`,
//! `last_seen_at`, `added_via`, `groups.last_seen_at` and the iOS only tables (`settings`, `meta`, the device tables) are
//! left exactly as the iOS code wrote them. On insert they get the same defaults a fresh iOS row gets.
//!
//! Units as in Swift: times are epoch milliseconds (`Int64(date.timeIntervalSince1970 * 1000)`), ids of contacts, rows and
//! sender key chains are 16 byte UUIDs, `current_epoch` is `Int64(bitPattern:)`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pizzini_client_core::actions::{Attachment, ChatLog, Reaction, Row, RowKind, Side};
use pizzini_client_core::issued::{ChainState, IssuedChain};
use pizzini_client_core::group::{ChatGroup, DeviceChainKey, GroupMember, GroupRole, MemberStatus};
use pizzini_client_core::ledger::{Ledger, Pending, PendingKind, Tombstone};
use pizzini_client_core::messenger::{Contact, ReadReceiptsMode};
use pizzini_client_core::outbox::{decode_companions, encode_companions, MessageId, OutboxEntry};
use pizzini_client_core::refresh::LogKind;
use pizzini_client_core::token;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{Error, Result};

pub fn ms(secs: f64) -> i64 {
    (secs * 1000.0).round() as i64
}

pub fn secs(ms: i64) -> f64 {
    ms as f64 / 1000.0
}

fn opt_ms(v: Option<f64>) -> Option<i64> {
    v.map(ms)
}

fn opt_secs(v: Option<i64>) -> Option<f64> {
    v.map(secs)
}

pub fn random_id() -> [u8; 16] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut b).expect("system random");
    // A version 4 UUID, which is what Swift's `UUID()` makes.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

/// A row id of the core (a string) to the 16 byte BLOB of `messages.id`. A 32 digit hex id is the bytes; a 24 digit one
/// (written by the interim Android persistence) is padded with four zero bytes; anything else is hashed. The same input
/// always gives the same bytes. The inverse is [`row_id_from_bytes`].
pub fn row_id_bytes(id: &str) -> [u8; 16] {
    fn unhex(s: &str) -> Option<Vec<u8>> {
        if s.len() % 2 != 0 || !s.is_ascii() {
            return None;
        }
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
    }
    let mut out = [0u8; 16];
    match unhex(id) {
        Some(b) if b.len() == 16 => out.copy_from_slice(&b),
        Some(b) if b.len() == 12 => out[..12].copy_from_slice(&b),
        _ => {
            let d = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
            out.copy_from_slice(&d.as_ref()[..16]);
        }
    }
    out
}

pub fn row_id_from_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// End a transaction. A `COMMIT` can fail and leave the transaction open (a deferred foreign key violation does exactly
/// that), and a connection stuck in a transaction turns every later single statement write into part of it, reported as
/// done but never durable. So a failed commit is followed by a rollback and the original error is what the caller sees.
pub fn commit(conn: &Connection) -> Result<()> {
    if let Err(e) = conn.execute_batch("COMMIT;") {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        return Err(e.into());
    }
    Ok(())
}

// ───── meta, device store ──────────────────────────────────────────────

pub fn meta_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
}

pub fn meta_put(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value", params![key, value])?;
    Ok(())
}

pub fn load_device_store(conn: &Connection) -> Result<Option<Vec<u8>>> {
    Ok(conn.query_row("SELECT blob FROM device_store WHERE id = 1", [], |r| r.get(0)).optional()?)
}

pub fn save_device_store(conn: &Connection, blob: &[u8], now_ms: i64) -> Result<()> {
    conn.execute(
        "INSERT INTO device_store (id, blob, updated_at) VALUES (1, ?1, ?2)
         ON CONFLICT(id) DO UPDATE SET blob = excluded.blob, updated_at = excluded.updated_at",
        params![blob, now_ms],
    )?;
    Ok(())
}

// ───── contacts ────────────────────────────────────────────────────────

fn mode_text(m: ReadReceiptsMode) -> &'static str {
    match m {
        ReadReceiptsMode::FollowDefault => "follow_default",
        ReadReceiptsMode::AlwaysOn => "always_on",
        ReadReceiptsMode::AlwaysOff => "always_off",
    }
}

fn mode_from(s: &str) -> ReadReceiptsMode {
    match s {
        "always_on" => ReadReceiptsMode::AlwaysOn,
        "always_off" => ReadReceiptsMode::AlwaysOff,
        _ => ReadReceiptsMode::FollowDefault,
    }
}

pub fn contact_id(conn: &Connection, identity: &[u8]) -> Result<Option<[u8; 16]>> {
    let id: Option<Vec<u8>> = conn.query_row("SELECT id FROM contacts WHERE identity_pub = ?1", [identity], |r| r.get(0)).optional()?;
    Ok(id.and_then(|v| v.try_into().ok()))
}

/// `upsertContact` (`SQLiteStorage.swift:684`) for the fields the core owns, plus the block list.
pub fn upsert_contact(conn: &Connection, c: &Contact, now_ms: i64) -> Result<()> {
    let existing = contact_id(conn, &c.identity)?;
    let id = existing.unwrap_or_else(random_id);
    let chain = c.outbound_chain.as_ref().map(token::encode_chain);
    conn.execute(
        "INSERT INTO contacts (id, identity_pub, display_name, session_established, added_at, last_chain_served_at, ttl_seconds,
                               read_receipts_mode, peer_verify_key, last_bundle_served_at, added_via, outbound_token_chain)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'unknown', ?11)
         ON CONFLICT(id) DO UPDATE SET
            identity_pub = excluded.identity_pub,
            display_name = excluded.display_name,
            session_established = excluded.session_established,
            last_chain_served_at = excluded.last_chain_served_at,
            ttl_seconds = excluded.ttl_seconds,
            read_receipts_mode = excluded.read_receipts_mode,
            peer_verify_key = excluded.peer_verify_key,
            last_bundle_served_at = excluded.last_bundle_served_at,
            outbound_token_chain = excluded.outbound_token_chain",
        params![
            id.as_slice(),
            c.identity,
            c.display_name,
            c.session_established,
            now_ms,
            opt_ms(c.last_chain_served_at),
            i64::from(c.ttl_seconds),
            mode_text(c.read_receipts),
            c.peer_verify_key,
            opt_ms(c.last_bundle_served_at),
            chain,
        ],
    )?;
    if c.blocked {
        conn.execute(
            "INSERT INTO blocked_identities (identity_pub, blocked_at) VALUES (?1, ?2) ON CONFLICT(identity_pub) DO NOTHING",
            params![c.identity, now_ms],
        )?;
    } else {
        conn.execute("DELETE FROM blocked_identities WHERE identity_pub = ?1", [&c.identity])?;
    }
    Ok(())
}

pub fn delete_contact(conn: &Connection, identity: &[u8]) -> Result<()> {
    conn.execute("DELETE FROM contacts WHERE identity_pub = ?1", [identity])?;
    Ok(())
}

pub fn load_contacts(conn: &Connection) -> Result<Vec<Contact>> {
    let blocked: HashSet<Vec<u8>> = {
        let mut s = conn.prepare("SELECT identity_pub FROM blocked_identities")?;
        let rows = s.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let mut stmt = conn.prepare(
        "SELECT identity_pub, display_name, session_established, last_chain_served_at, ttl_seconds, read_receipts_mode,
                peer_verify_key, last_bundle_served_at, outbound_token_chain
         FROM contacts ORDER BY added_at ASC, id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        let identity: Vec<u8> = r.get(0)?;
        let chain: Option<Vec<u8>> = r.get(8)?;
        Ok(Contact {
            blocked: blocked.contains(&identity),
            identity,
            display_name: r.get(1)?,
            session_established: r.get::<_, i64>(2)? != 0,
            last_chain_served_at: opt_secs(r.get(3)?),
            ttl_seconds: u32::try_from(r.get::<_, i64>(4)?).unwrap_or(pizzini_client_core::messenger::DEFAULT_TTL_SECONDS),
            read_receipts: mode_from(&r.get::<_, String>(5)?),
            peer_verify_key: r.get(6)?,
            last_bundle_served_at: opt_secs(r.get(7)?),
            outbound_chain: chain.and_then(|c| token::decode_chain(&c)),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

// ───── messages (the rows of a conversation) ───────────────────────────

fn side_text(s: Side) -> &'static str {
    match s {
        Side::Me => "me",
        Side::Peer => "peer",
    }
}

fn kind_text(k: RowKind) -> &'static str {
    match k {
        RowKind::Text => "whisper",
        RowKind::System => "system",
        RowKind::Attachment => "attachment",
    }
}

/// `Some(contact id)` for a 33 byte identity scope, `None` for a group scope; an error for neither.
fn owner(conn: &Connection, scope: &[u8]) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    match scope.len() {
        33 => match contact_id(conn, scope)? {
            Some(id) => Ok((Some(id.to_vec()), None)),
            None => Err(Error::Invalid("a conversation log for an identity that is not a contact")),
        },
        16 => Ok((None, Some(scope.to_vec()))),
        _ => Err(Error::Invalid("a conversation scope is an identity (33 bytes) or a group id (16 bytes)")),
    }
}

/// `upsertMessage` plus `setReactions` (one row, in the caller's transaction).
pub fn upsert_row(conn: &Connection, scope: &[u8], r: &Row) -> Result<()> {
    let (contact, group) = owner(conn, scope)?;
    let id = row_id_bytes(&r.id);
    let a = r.attachment.as_ref();
    conn.execute(
        "INSERT INTO messages (id, contact_id, group_id, side, text, kind, bytes, timestamp, message_id, read_at, sender_peer_id,
                               group_message_id, attachment_id, attachment_filename, attachment_byte_size, attachment_mime,
                               attachment_tier, attachment_sandbox_path, attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
         ON CONFLICT(id) DO UPDATE SET
            side = excluded.side, text = excluded.text, kind = excluded.kind, timestamp = excluded.timestamp,
            message_id = excluded.message_id, read_at = excluded.read_at, sender_peer_id = excluded.sender_peer_id,
            group_message_id = excluded.group_message_id, attachment_id = excluded.attachment_id,
            attachment_filename = excluded.attachment_filename, attachment_byte_size = excluded.attachment_byte_size,
            attachment_mime = excluded.attachment_mime, attachment_tier = excluded.attachment_tier,
            attachment_sandbox_path = excluded.attachment_sandbox_path, attachment_is_inbound = excluded.attachment_is_inbound,
            reply_to = excluded.reply_to, edited_at = excluded.edited_at, deleted_at = excluded.deleted_at, ref_id = excluded.ref_id",
        params![
            id.as_slice(),
            contact,
            group,
            side_text(r.side),
            r.text,
            kind_text(r.kind),
            ms(r.timestamp),
            r.message_id,
            opt_ms(r.read_at),
            r.sender_peer_id,
            r.group_message_id,
            a.map(|a| a.attachment_id.clone()),
            a.map(|a| a.filename.clone()),
            a.map(|a| a.byte_size as i64),
            a.map(|a| a.mime.clone()),
            a.map(|a| if a.tier.is_empty() { "textFamily".to_string() } else { a.tier.clone() }),
            a.and_then(|a| a.sandbox_path.clone()),
            a.map(|a| a.is_inbound),
            r.reply_to,
            opt_ms(r.edited_at),
            opt_ms(r.deleted_at),
            r.ref_id,
        ],
    )?;
    conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", [id.as_slice()])?;
    for re in &r.reactions {
        conn.execute(
            "INSERT OR REPLACE INTO message_reactions (message_id, reactor, emoji, reacted_at) VALUES (?1, ?2, ?3, ?4)",
            params![id.as_slice(), re.reactor, re.emoji, ms(re.at)],
        )?;
    }
    Ok(())
}

pub fn delete_row(conn: &Connection, id: &[u8]) -> Result<()> {
    conn.execute("DELETE FROM message_reactions WHERE message_id = ?1", [id])?;
    conn.execute("DELETE FROM messages WHERE id = ?1", [id])?;
    Ok(())
}

/// The ids of the rows stored for `scope`.
pub fn row_ids(conn: &Connection, scope: &[u8]) -> Result<Vec<Vec<u8>>> {
    let (contact, group) = owner(conn, scope)?;
    let (sql, arg) = match (contact, group) {
        (Some(c), _) => ("SELECT id FROM messages WHERE contact_id = ?1", c),
        (_, Some(g)) => ("SELECT id FROM messages WHERE group_id = ?1", g),
        _ => unreachable!(),
    };
    let mut s = conn.prepare(sql)?;
    let rows = s.query_map([arg], |r| r.get::<_, Vec<u8>>(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The newest row time of a scope: keeps `contacts.last_message_at` and `groups.last_message_at` meaningful for the iOS app.
pub fn touch_last_message(conn: &Connection, scope: &[u8], newest_ms: i64) -> Result<()> {
    match scope.len() {
        33 => conn.execute(
            "UPDATE contacts SET last_message_at = ?2 WHERE identity_pub = ?1 AND (last_message_at IS NULL OR last_message_at < ?2)",
            params![scope, newest_ms],
        )?,
        16 => conn.execute(
            "UPDATE groups SET last_message_at = ?2 WHERE id = ?1 AND (last_message_at IS NULL OR last_message_at < ?2)",
            params![scope, newest_ms],
        )?,
        _ => 0,
    };
    Ok(())
}

pub fn load_log(conn: &Connection, scope: &[u8]) -> Result<ChatLog> {
    let (contact, group) = owner(conn, scope)?;
    let (filter, arg) = match (contact, group) {
        (Some(c), _) => ("contact_id = ?1", c),
        (_, Some(g)) => ("group_id = ?1", g),
        _ => unreachable!(),
    };
    let mut reactions: HashMap<Vec<u8>, Vec<Reaction>> = HashMap::new();
    {
        let mut s = conn.prepare(&format!(
            "SELECT r.message_id, r.reactor, r.emoji, r.reacted_at FROM message_reactions r JOIN messages m ON m.id = r.message_id
             WHERE m.{filter} ORDER BY r.reacted_at ASC"
        ))?;
        let rows = s.query_map([&arg], |r| Ok((r.get::<_, Vec<u8>>(0)?, Reaction { reactor: r.get(1)?, emoji: r.get(2)?, at: secs(r.get(3)?) })))?;
        for x in rows {
            let (id, re) = x?;
            reactions.entry(id).or_default().push(re);
        }
    }
    let mut s = conn.prepare(&format!(
        "SELECT id, side, text, kind, timestamp, message_id, read_at, sender_peer_id, group_message_id, attachment_id,
                attachment_filename, attachment_byte_size, attachment_mime, attachment_tier, attachment_sandbox_path,
                attachment_is_inbound, reply_to, edited_at, deleted_at, ref_id
         FROM messages WHERE {filter} ORDER BY timestamp ASC, id ASC"
    ))?;
    let rows = s.query_map([&arg], |r| {
        let id: Vec<u8> = r.get(0)?;
        let kind = match r.get::<_, String>(3)?.as_str() {
            "system" => RowKind::System,
            "attachment" => RowKind::Attachment,
            _ => RowKind::Text,
        };
        let attachment_id: Option<Vec<u8>> = r.get(9)?;
        let attachment = attachment_id.map(|aid| -> rusqlite::Result<Attachment> {
            Ok(Attachment {
                attachment_id: aid,
                filename: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                byte_size: r.get::<_, Option<i64>>(11)?.unwrap_or(0).max(0) as u64,
                mime: r.get::<_, Option<String>>(12)?.unwrap_or_default(),
                tier: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
                sandbox_path: r.get(14)?,
                is_inbound: r.get::<_, Option<i64>>(15)?.unwrap_or(0) != 0,
            })
        });
        Ok(Row {
            side: if r.get::<_, String>(1)? == "me" { Side::Me } else { Side::Peer },
            text: r.get(2)?,
            kind,
            timestamp: secs(r.get(4)?),
            message_id: r.get(5)?,
            read_at: opt_secs(r.get(6)?),
            sender_peer_id: r.get(7)?,
            group_message_id: r.get(8)?,
            attachment: attachment.transpose()?,
            reply_to: r.get(16)?,
            edited_at: opt_secs(r.get(17)?),
            deleted_at: opt_secs(r.get(18)?),
            ref_id: r.get(19)?,
            reactions: reactions.remove(&id).unwrap_or_default(),
            id: row_id_from_bytes(&id),
        })
    })?;
    Ok(ChatLog { rows: rows.collect::<std::result::Result<_, _>>()? })
}

/// Every conversation scope that has rows (contact identities and group ids).
pub fn log_scopes(conn: &Connection) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut s = conn.prepare("SELECT DISTINCT c.identity_pub FROM messages m JOIN contacts c ON c.id = m.contact_id")?;
    for x in s.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        out.push(x?);
    }
    let mut s = conn.prepare("SELECT DISTINCT group_id FROM messages WHERE group_id IS NOT NULL")?;
    for x in s.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        out.push(x?);
    }
    Ok(out)
}

// ───── groups ──────────────────────────────────────────────────────────

fn role_text(r: GroupRole) -> &'static str {
    match r {
        GroupRole::Admin => "admin",
        GroupRole::Member => "member",
    }
}

fn status_text(s: MemberStatus) -> &'static str {
    match s {
        MemberStatus::Active => "active",
        MemberStatus::PendingSkdm => "pendingSKDM",
        MemberStatus::Removed => "removed",
    }
}

fn status_from(s: &str) -> MemberStatus {
    match s {
        "pendingSKDM" => MemberStatus::PendingSkdm,
        "removed" => MemberStatus::Removed,
        _ => MemberStatus::Active,
    }
}

/// `upsertGroup` and the side tables: the group row, members (with the chain of device 1), the chains of devices 2 to 5,
/// the ops that wait for their epoch and the sliding window of op digests.
/// The byte behind the packed recipients that marks a group on version 3.
pub const PQ_GROUP_MARKER: u8 = 3;

pub fn upsert_group(conn: &Connection, g: &ChatGroup, now_ms: i64) -> Result<()> {
    let mut recipients = Vec::with_capacity(g.my_skdm_recipients.len() * 33);
    for p in &g.my_skdm_recipients {
        recipients.extend_from_slice(p); // a BTreeSet iterates sorted by bytes, like `pack33ByteSet`
    }
    // A group on version 3 (post-quantum signatures, docs/PROTOCOL.md 13.10) puts one marker byte behind the packed recipients.
    // The schema has no column for it, and a new migration would have to be made in the shared Swift history; a version 2 group
    // is written exactly as before and a reader that does not know the byte sees a length that is not a multiple of 33.
    if g.pq {
        recipients.push(PQ_GROUP_MARKER);
    }
    conn.execute(
        "INSERT INTO groups (id, display_name, created_at, current_epoch, last_op_digest, my_current_distribution_id,
                             sent_since_rotation, last_rotated_at, my_skdm_recipients, pending_invitation)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(id) DO UPDATE SET
            display_name = excluded.display_name, current_epoch = excluded.current_epoch, last_op_digest = excluded.last_op_digest,
            my_current_distribution_id = excluded.my_current_distribution_id, sent_since_rotation = excluded.sent_since_rotation,
            last_rotated_at = excluded.last_rotated_at, my_skdm_recipients = excluded.my_skdm_recipients,
            pending_invitation = excluded.pending_invitation",
        params![
            g.id.as_slice(),
            g.display_name,
            ms(g.created_at),
            g.current_epoch as i64,
            g.last_op_digest.as_slice(),
            g.my_current_distribution_id.as_ref().map(|d| d.to_vec()),
            i64::from(g.sent_since_rotation),
            ms(g.last_rotated_at),
            recipients,
            g.pending_invitation,
        ],
    )?;
    conn.execute("DELETE FROM group_members WHERE group_id = ?1", [g.id.as_slice()])?;
    for m in &g.members {
        conn.execute(
            "INSERT INTO group_members (group_id, peer_id, display_name, role, joined_at_epoch, status, added_by, current_distribution_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                g.id.as_slice(),
                m.peer_id.as_slice(),
                m.display_name,
                role_text(m.role),
                m.joined_at_epoch as i64,
                status_text(m.status),
                m.added_by.as_ref().map(|p| p.to_vec()),
                g.member_distribution_ids.get(&m.peer_id).map(|d| d.to_vec()),
            ],
        )?;
    }
    conn.execute("DELETE FROM group_device_chains WHERE group_id = ?1", [g.id.as_slice()])?;
    for (peer, per_device) in &g.device_distribution_ids {
        for (device, dist) in per_device.iter().filter(|(d, _)| (2..=5).contains(*d)) {
            conn.execute(
                "INSERT INTO group_device_chains (group_id, peer_id, device, distribution_id) VALUES (?1, ?2, ?3, ?4)",
                params![g.id.as_slice(), peer.as_slice(), i64::from(*device), dist.as_slice()],
            )?;
        }
    }
    // Ops that wait: keep the time an op first arrived, drop the ones that are gone.
    let keep: HashSet<&Vec<u8>> = g.pending_ops.iter().collect();
    {
        let mut s = conn.prepare("SELECT op_bytes FROM group_pending_ops WHERE group_id = ?1")?;
        let old: Vec<Vec<u8>> = s.query_map([g.id.as_slice()], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
        for o in old.iter().filter(|o| !keep.contains(o)) {
            conn.execute("DELETE FROM group_pending_ops WHERE group_id = ?1 AND op_bytes = ?2", params![g.id.as_slice(), o])?;
        }
    }
    for (i, op) in g.pending_ops.iter().enumerate() {
        conn.execute(
            "INSERT OR IGNORE INTO group_pending_ops (group_id, received_at, op_bytes) VALUES (?1, ?2, ?3)",
            params![g.id.as_slice(), now_ms + i as i64, op],
        )?;
    }
    conn.execute("DELETE FROM group_op_digests WHERE group_id = ?1", [g.id.as_slice()])?;
    for (epoch, digest) in &g.recent_op_digests {
        conn.execute(
            "INSERT INTO group_op_digests (group_id, epoch, digest) VALUES (?1, ?2, ?3)",
            params![g.id.as_slice(), *epoch as i64, digest.as_slice()],
        )?;
    }
    Ok(())
}

pub fn delete_group(conn: &Connection, id: &[u8]) -> Result<()> {
    conn.execute("DELETE FROM groups WHERE id = ?1", [id])?; // members, ops, digests, device chains and messages cascade
    Ok(())
}

fn arr<const N: usize>(v: Vec<u8>) -> Option<[u8; N]> {
    v.try_into().ok()
}

pub fn load_groups(conn: &Connection) -> Result<Vec<ChatGroup>> {
    struct Head {
        id: [u8; 16],
        name: String,
        created: i64,
        epoch: i64,
        digest: [u8; 32],
        my_dist: Option<[u8; 16]>,
        sent: i64,
        rotated: i64,
        recipients: Vec<u8>,
        pending: bool,
    }
    let heads: Vec<Head> = {
        let mut s = conn.prepare(
            "SELECT id, display_name, created_at, current_epoch, last_op_digest, my_current_distribution_id, sent_since_rotation,
                    last_rotated_at, my_skdm_recipients, pending_invitation FROM groups ORDER BY created_at ASC, id ASC",
        )?;
        let rows = s.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Option<Vec<u8>>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Vec<u8>>(8)?,
                r.get::<_, i64>(9)? != 0,
            ))
        })?;
        let mut out = Vec::new();
        for x in rows {
            let (id, name, created, epoch, digest, my_dist, sent, rotated, recipients, pending) = x?;
            let (Some(id), Some(digest)) = (arr::<16>(id), arr::<32>(digest)) else { continue };
            out.push(Head { id, name, created, epoch, digest, my_dist: my_dist.and_then(arr::<16>), sent, rotated, recipients, pending });
        }
        out
    };
    let mut groups = Vec::new();
    for h in heads {
        let mut members = Vec::new();
        let mut member_dist: BTreeMap<[u8; 33], [u8; 16]> = BTreeMap::new();
        {
            let mut s = conn.prepare(
                "SELECT peer_id, display_name, role, joined_at_epoch, status, added_by, current_distribution_id FROM group_members
                 WHERE group_id = ?1 ORDER BY joined_at_epoch ASC, peer_id ASC",
            )?;
            let rows = s.query_map([h.id.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                ))
            })?;
            for x in rows {
                let (peer, name, role, joined, status, added_by, dist) = x?;
                let Some(peer_id) = arr::<33>(peer) else { continue };
                members.push(GroupMember {
                    peer_id,
                    display_name: name,
                    role: if role == "admin" { GroupRole::Admin } else { GroupRole::Member },
                    joined_at_epoch: joined as u64,
                    status: status_from(&status),
                    added_by: added_by.and_then(arr::<33>),
                });
                if let Some(d) = dist.and_then(arr::<16>) {
                    member_dist.insert(peer_id, d);
                }
            }
        }
        let mut device_dist: BTreeMap<[u8; 33], BTreeMap<u8, [u8; 16]>> = BTreeMap::new();
        {
            let mut s = conn.prepare("SELECT peer_id, device, distribution_id FROM group_device_chains WHERE group_id = ?1")?;
            let rows = s.query_map([h.id.as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
            for x in rows {
                let (peer, device, dist) = x?;
                if let (Some(p), Ok(d), Some(dist)) = (arr::<33>(peer), u8::try_from(device), arr::<16>(dist)) {
                    device_dist.entry(p).or_default().insert(d, dist);
                }
            }
        }
        let pending_ops: Vec<Vec<u8>> = {
            let mut s = conn.prepare("SELECT op_bytes FROM group_pending_ops WHERE group_id = ?1 ORDER BY received_at ASC")?;
            let v = s.query_map([h.id.as_slice()], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
            v
        };
        let mut digests: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
        {
            let mut s = conn.prepare("SELECT epoch, digest FROM group_op_digests WHERE group_id = ?1")?;
            let rows = s.query_map([h.id.as_slice()], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
            for x in rows {
                let (e, d) = x?;
                if let Some(d) = arr::<32>(d) {
                    digests.insert(e as u64, d);
                }
            }
        }
        let (packed, pq) = match h.recipients.split_last() {
            Some((&PQ_GROUP_MARKER, rest)) if rest.len() % 33 == 0 => (rest, true),
            _ => (h.recipients.as_slice(), false),
        };
        let recipients: BTreeSet<[u8; 33]> = if packed.len() % 33 == 0 {
            packed.chunks(33).filter_map(|c| arr::<33>(c.to_vec())).collect()
        } else {
            BTreeSet::new()
        };
        groups.push(ChatGroup {
            id: h.id,
            display_name: h.name,
            members,
            created_at: secs(h.created),
            current_epoch: h.epoch as u64,
            last_op_digest: h.digest,
            pending_ops,
            my_current_distribution_id: h.my_dist,
            member_distribution_ids: member_dist,
            device_distribution_ids: device_dist,
            skdm_device_recipients: BTreeSet::<DeviceChainKey>::new(),
            previous_member_distribution_ids: BTreeMap::new(),
            sent_since_rotation: u32::try_from(h.sent).unwrap_or(0),
            last_rotated_at: secs(h.rotated),
            my_skdm_recipients: recipients,
            pending_invitation: h.pending,
            recent_op_digests: digests,
            undo: Default::default(),
            head_records: Default::default(),
            pq,
        });
    }
    Ok(groups)
}

// ───── outbox ──────────────────────────────────────────────────────────

pub fn upsert_outbox(conn: &Connection, e: &OutboxEntry) -> Result<()> {
    conn.execute(
        "INSERT INTO outbox (message_id, recipient_peer_id, sealed_ciphertext, token, ttl, sent_at, retries, delivered_at, failed_at,
                             relayed_at, attachment_id, chunk_index, chunk_count, group_message_id, read_at, recipient_device, companions)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
         ON CONFLICT(message_id) DO UPDATE SET
            recipient_peer_id = excluded.recipient_peer_id, sealed_ciphertext = excluded.sealed_ciphertext, token = excluded.token,
            ttl = excluded.ttl, sent_at = excluded.sent_at, retries = excluded.retries, delivered_at = excluded.delivered_at,
            failed_at = excluded.failed_at, relayed_at = excluded.relayed_at, attachment_id = excluded.attachment_id,
            chunk_index = excluded.chunk_index, chunk_count = excluded.chunk_count, group_message_id = excluded.group_message_id,
            read_at = excluded.read_at, recipient_device = excluded.recipient_device, companions = excluded.companions",
        params![
            e.message_id.as_slice(),
            e.recipient_peer_id,
            e.sealed,
            e.token,
            e.ttl as i64,
            ms(e.sent_at),
            i64::from(e.retries),
            opt_ms(e.delivered_at),
            opt_ms(e.failed_at),
            opt_ms(e.relayed_at),
            e.attachment_id,
            e.chunk_index.map(i64::from),
            e.chunk_count.map(i64::from),
            e.group_message_id,
            opt_ms(e.read_at),
            e.recipient_device.map(i64::from),
            encode_companions(e.companions.as_deref()),
        ],
    )?;
    Ok(())
}

pub fn delete_outbox(conn: &Connection, message_id: &[u8]) -> Result<()> {
    conn.execute("DELETE FROM outbox WHERE message_id = ?1", [message_id])?;
    Ok(())
}

pub fn load_outbox(conn: &Connection) -> Result<Vec<OutboxEntry>> {
    let mut s = conn.prepare(
        "SELECT message_id, recipient_peer_id, sealed_ciphertext, token, ttl, sent_at, retries, delivered_at, failed_at, relayed_at,
                attachment_id, chunk_index, chunk_count, group_message_id, read_at, recipient_device, companions
         FROM outbox ORDER BY sent_at ASC, message_id ASC",
    )?;
    let rows = s.query_map([], |r| {
        let mid: Vec<u8> = r.get(0)?;
        let companions: Option<Vec<u8>> = r.get(16)?;
        Ok((mid, OutboxEntry {
            message_id: [0u8; 16],
            recipient_peer_id: r.get(1)?,
            sealed: r.get(2)?,
            token: r.get(3)?,
            ttl: r.get::<_, i64>(4)? as f64,
            sent_at: secs(r.get(5)?),
            retries: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
            delivered_at: opt_secs(r.get(7)?),
            failed_at: opt_secs(r.get(8)?),
            relayed_at: opt_secs(r.get(9)?),
            attachment_id: r.get(10)?,
            chunk_index: r.get::<_, Option<i64>>(11)?.and_then(|v| u32::try_from(v).ok()),
            chunk_count: r.get::<_, Option<i64>>(12)?.and_then(|v| u32::try_from(v).ok()),
            group_message_id: r.get(13)?,
            read_at: opt_secs(r.get(14)?),
            recipient_device: r.get::<_, Option<i64>>(15)?.and_then(|v| u8::try_from(v).ok()),
            companions: decode_companions(companions.as_deref()),
        }))
    })?;
    let mut out = Vec::new();
    for x in rows {
        let (mid, mut e) = x?;
        let Some(id) = arr::<16>(mid) else { continue };
        e.message_id = id as MessageId;
        out.push(e);
    }
    Ok(out)
}

// ───── action ledger ───────────────────────────────────────────────────

pub fn save_ledger(conn: &Connection, l: &Ledger) -> Result<()> {
    conn.execute("DELETE FROM action_tombstones", [])?;
    conn.execute("DELETE FROM action_pending", [])?;
    for t in l.tombstones() {
        conn.execute(
            "INSERT OR REPLACE INTO action_tombstones (scope, ref, author, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![t.scope, t.reference, t.author, ms(t.expires_at)],
        )?;
    }
    for p in l.pending() {
        conn.execute(
            "INSERT OR REPLACE INTO action_pending (scope, target, author, kind, text, sent_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![p.scope, p.target, p.author, p.kind as i64, p.text, ms(p.sent_at), ms(p.expires_at)],
        )?;
    }
    Ok(())
}

pub fn load_ledger(conn: &Connection) -> Result<Ledger> {
    let mut tombstones = Vec::new();
    let mut s = conn.prepare("SELECT scope, ref, author, expires_at FROM action_tombstones")?;
    for x in s.query_map([], |r| Ok(Tombstone { scope: r.get(0)?, reference: r.get(1)?, author: r.get(2)?, expires_at: secs(r.get(3)?) }))? {
        tombstones.push(x?);
    }
    let mut pending = Vec::new();
    let mut s = conn.prepare("SELECT scope, target, author, kind, text, sent_at, expires_at FROM action_pending")?;
    let rows = s.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?)))?;
    for x in rows {
        let (scope, target, author, kind, text, sent, exp) = x?;
        let kind = match kind {
            1 => PendingKind::Edit,
            2 => PendingKind::Delete,
            _ => continue,
        };
        pending.push(Pending { scope, target, author, kind, text, sent_at: secs(sent), expires_at: secs(exp) });
    }
    Ok(Ledger::from_parts(tombstones, pending))
}

// ───── session refresh log ─────────────────────────────────────────────

fn log_kind(k: LogKind) -> i64 {
    match k {
        LogKind::Initiated => 0,
        LogKind::RowShown => 1,
    }
}

/// `recordSessionRefreshLog`: insert what is new, drop rows older than two days.
pub fn save_refresh_log(conn: &Connection, log: &[(Vec<u8>, LogKind, f64)], now_ms: i64) -> Result<()> {
    for (peer, kind, at) in log {
        conn.execute(
            "INSERT OR IGNORE INTO session_refresh_log (peer, kind, attempted_at) VALUES (?1, ?2, ?3)",
            params![peer, log_kind(*kind), ms(*at)],
        )?;
    }
    conn.execute("DELETE FROM session_refresh_log WHERE attempted_at < ?1", [now_ms - 2 * 24 * 3600 * 1000])?;
    Ok(())
}

pub fn load_refresh_log(conn: &Connection) -> Result<Vec<(Vec<u8>, LogKind, f64)>> {
    let mut s = conn.prepare("SELECT peer, kind, attempted_at FROM session_refresh_log ORDER BY attempted_at ASC")?;
    let rows = s.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))?;
    let mut out = Vec::new();
    for x in rows {
        let (peer, kind, at) = x?;
        let kind = match kind {
            0 => LogKind::Initiated,
            1 => LogKind::RowShown,
            _ => continue,
        };
        out.push((peer, kind, secs(at)));
    }
    Ok(out)
}

/// The register of issued chains (`issued_chains`). A row whose blobs have the wrong size cannot be a row this code wrote
/// and is skipped; an unknown `state` counts as revoked, so the relays are told to forget the chain instead of announcing it.
pub fn load_issued(conn: &Connection) -> Result<Vec<IssuedChain>> {
    let mut s = conn.prepare(
        "SELECT base_chain_id, owner_identity, owner_device, root, length, step_version, state, issued_at, changed_at
         FROM issued_chains ORDER BY base_chain_id",
    )?;
    let rows = s.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Vec<u8>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, i64>(8)?,
        ))
    })?;
    let mut out = Vec::new();
    for x in rows {
        let (id, owner, device, root, length, version, state, issued_at, changed_at) = x?;
        let (Ok(base_chain_id), Ok(root)) = (<[u8; 16]>::try_from(id.as_slice()), <[u8; 32]>::try_from(root.as_slice())) else { continue };
        let (Ok(owner_device), Ok(length), Ok(step_version)) = (u8::try_from(device), u32::try_from(length), u8::try_from(version)) else {
            continue;
        };
        out.push(IssuedChain {
            base_chain_id,
            owner_identity: owner,
            owner_device,
            root,
            length,
            step_version,
            state: ChainState::from_code(state).unwrap_or(ChainState::Revoked),
            issued_at,
            changed_at,
        });
    }
    Ok(out)
}

pub fn upsert_issued(conn: &Connection, c: &IssuedChain) -> Result<()> {
    conn.execute(
        "INSERT INTO issued_chains (base_chain_id, owner_identity, owner_device, root, length, step_version, state, issued_at, changed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(base_chain_id) DO UPDATE SET
            owner_identity = excluded.owner_identity,
            owner_device = excluded.owner_device,
            root = excluded.root,
            length = excluded.length,
            step_version = excluded.step_version,
            state = excluded.state,
            issued_at = excluded.issued_at,
            changed_at = excluded.changed_at",
        params![
            c.base_chain_id.as_slice(),
            c.owner_identity,
            i64::from(c.owner_device),
            c.root.as_slice(),
            i64::from(c.length),
            i64::from(c.step_version),
            i64::from(c.state.code()),
            c.issued_at,
            c.changed_at,
        ],
    )?;
    Ok(())
}

pub fn delete_issued(conn: &Connection, id: &[u8; 16]) -> Result<()> {
    conn.execute("DELETE FROM issued_chains WHERE base_chain_id = ?1", [id.as_slice()])?;
    Ok(())
}
