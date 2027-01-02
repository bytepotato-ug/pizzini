//! The linked devices tables of the iOS schema v6 (`device_lists`, `linked_devices`, `device_peers`, `device_backlog`) and the
//! `meta` rows that belong to them (`link_pending_since`, `primary_restore_wait_since`, `primary_restore_proven`, `restore_report`, `own_list_removal_until`, `sync.<object>`), read and written as
//! one [`DeviceStateView`]. Written the way `Storage+Devices.swift`, `DeviceDirectory.swift` and `Storage+AccountSync.swift`
//! write them, so an iOS database and an Android database stay readable by each other.
//!
//! The view is small (at most 5 devices per account, at most 100 backlog items per device), so a commit that changed it
//! replaces the tables whole, inside the commit's transaction.

use pizzini_client_core::devices::directory::{BacklogItem, Channel, DeviceStateView, OwnDevice, RestoreReport};
use pizzini_client_core::token::{decode_chain, encode_chain};
use rusqlite::{params, Connection};

use crate::error::Result;
use crate::repo::{meta_get, meta_put, ms};

fn be8(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

fn from_be8(b: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(b).ok().map(u64::from_be_bytes)
}

fn secs(ms: i64) -> f64 {
    ms as f64 / 1000.0
}

/// Replace the device tables and meta rows with `v`.
pub fn save(conn: &Connection, v: &DeviceStateView, now_ms: i64) -> Result<()> {
    conn.execute("DELETE FROM device_lists", [])?;
    for (identity, counter, wire) in &v.lists {
        conn.execute(
            "INSERT INTO device_lists (identity_pub, counter, signed_list, received_at) VALUES (?1, ?2, ?3, ?4)",
            params![identity, i64::from(*counter), wire, now_ms],
        )?;
    }
    conn.execute("DELETE FROM linked_devices", [])?;
    for d in &v.own_devices {
        conn.execute(
            "INSERT INTO linked_devices (device_id, name, added_at, is_local) VALUES (?1, ?2, ?3, ?4)",
            params![i64::from(d.id), d.name, ms(d.added_at), i64::from(d.is_local)],
        )?;
    }
    conn.execute("DELETE FROM device_peers", [])?;
    for (identity, device, ch) in &v.channels {
        conn.execute(
            "INSERT INTO device_peers (peer_identity, device, session_established, outbound_token_chain, last_chain_served_at, last_bundle_served_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                identity,
                i64::from(*device),
                i64::from(ch.session_established),
                ch.outbound_chain.as_ref().map(encode_chain),
                ch.last_chain_served_at.map(ms),
                ch.last_bundle_served_at.map(ms),
            ],
        )?;
    }
    conn.execute("DELETE FROM device_backlog", [])?;
    for b in &v.backlog {
        conn.execute(
            "INSERT INTO device_backlog (id, peer_identity, device, message_id, inner, ttl, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![b.id, b.peer, i64::from(b.device), b.message_id.as_slice(), b.inner, i64::from(b.ttl), ms(b.created_at)],
        )?;
    }
    for (key, value) in [("link_pending_since", v.link_pending_since), ("primary_restore_wait_since", v.primary_restore_wait), ("own_list_removal_until", v.own_list_removal_until)] {
        match value {
            Some(t) => meta_put(conn, key, &be8(ms(t) as u64))?,
            None => {
                conn.execute("DELETE FROM meta WHERE key = ?1", [key])?;
            }
        }
    }
    // Device numbers are 2 to 5: at most four bytes. The report is `kept` count, `kept`, then `dropped`.
    if v.primary_restore_proven.is_empty() {
        conn.execute("DELETE FROM meta WHERE key = 'primary_restore_proven'", [])?;
    } else {
        meta_put(conn, "primary_restore_proven", &v.primary_restore_proven)?;
    }
    match &v.restore_report {
        Some(r) => {
            let mut blob = vec![u8::try_from(r.kept.len()).unwrap_or(0)];
            blob.extend_from_slice(&r.kept);
            blob.extend_from_slice(&r.dropped);
            meta_put(conn, "restore_report", &blob)?;
        }
        None => {
            conn.execute("DELETE FROM meta WHERE key = 'restore_report'", [])?;
        }
    }
    for (k, stamp) in &v.stamps {
        meta_put(conn, &format!("sync.{k}"), &be8(*stamp))?;
    }
    // Blocked identities that are no contact share the table with the blocked contacts (the contact rows are written with the
    // contacts, before this runs). A row that belongs to no contact and is no longer listed is an unblocked stranger.
    conn.execute("DELETE FROM blocked_identities WHERE identity_pub NOT IN (SELECT identity_pub FROM contacts)", [])?;
    for identity in &v.blocked_unknown {
        conn.execute(
            "INSERT INTO blocked_identities (identity_pub, blocked_at) SELECT ?1, ?2
             WHERE NOT EXISTS (SELECT 1 FROM contacts WHERE identity_pub = ?1) ON CONFLICT(identity_pub) DO NOTHING",
            params![identity, now_ms],
        )?;
    }
    Ok(())
}

/// Read everything `save` wrote.
pub fn load(conn: &Connection) -> Result<DeviceStateView> {
    let mut v = DeviceStateView::default();
    let mut s = conn.prepare("SELECT identity_pub, counter, signed_list FROM device_lists ORDER BY identity_pub")?;
    for r in s.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?)))? {
        let (i, c, w) = r?;
        v.lists.push((i, u32::try_from(c).unwrap_or(0), w));
    }
    let mut s = conn.prepare("SELECT device_id, name, added_at, is_local FROM linked_devices ORDER BY device_id")?;
    for r in s.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)))? {
        let (id, name, added, local) = r?;
        v.own_devices.push(OwnDevice { id: u8::try_from(id).unwrap_or(1), name, added_at: secs(added), is_local: local != 0 });
    }
    let mut s = conn.prepare(
        "SELECT peer_identity, device, session_established, outbound_token_chain, last_chain_served_at, last_bundle_served_at FROM device_peers ORDER BY peer_identity, device",
    )?;
    for r in s.query_map([], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<Vec<u8>>>(3)?, r.get::<_, Option<i64>>(4)?, r.get::<_, Option<i64>>(5)?))
    })? {
        let (identity, device, est, chain, chain_at, bundle_at) = r?;
        v.channels.push((
            identity,
            u8::try_from(device).unwrap_or(1),
            Channel {
                session_established: est != 0,
                outbound_chain: chain.as_deref().and_then(decode_chain),
                last_chain_served_at: chain_at.map(secs),
                last_bundle_served_at: bundle_at.map(secs),
            },
        ));
    }
    let mut s = conn.prepare("SELECT id, peer_identity, device, message_id, inner, ttl, created_at FROM device_backlog ORDER BY id")?;
    for r in s.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, i64>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Vec<u8>>(4)?, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?))
    })? {
        let (id, peer, device, mid, inner, ttl, at) = r?;
        let Ok(message_id) = <[u8; 16]>::try_from(mid.as_slice()) else { continue };
        v.backlog.push(BacklogItem { id, peer, device: u8::try_from(device).unwrap_or(1), message_id, inner, ttl: u32::try_from(ttl).unwrap_or(0), created_at: secs(at) });
    }
    v.link_pending_since = meta_get(conn, "link_pending_since")?.as_deref().and_then(from_be8).map(|m| secs(m as i64));
    v.primary_restore_wait = meta_get(conn, "primary_restore_wait_since")?.as_deref().and_then(from_be8).map(|m| secs(m as i64));
    v.own_list_removal_until = meta_get(conn, "own_list_removal_until")?.as_deref().and_then(from_be8).map(|m| secs(m as i64));
    v.primary_restore_proven = meta_get(conn, "primary_restore_proven")?.filter(|b| b.len() <= 4 && b.iter().all(|d| (2..=5).contains(d))).unwrap_or_default();
    v.restore_report = meta_get(conn, "restore_report")?.and_then(|b| {
        let (n, rest) = b.split_first()?;
        let n = usize::from(*n);
        (n <= rest.len() && rest.len() <= 4).then(|| RestoreReport { kept: rest[..n].to_vec(), dropped: rest[n..].to_vec() })
    });
    let mut s = conn.prepare("SELECT key, value FROM meta WHERE key LIKE 'sync.%' ORDER BY key")?;
    for r in s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))? {
        let (k, val) = r?;
        if let (Some(name), Some(stamp)) = (k.strip_prefix("sync."), from_be8(&val)) {
            v.stamps.push((name.to_string(), stamp));
        }
    }
    let mut s = conn.prepare("SELECT identity_pub FROM blocked_identities WHERE identity_pub NOT IN (SELECT identity_pub FROM contacts) ORDER BY identity_pub")?;
    for r in s.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        v.blocked_unknown.push(r?);
    }
    Ok(v)
}
