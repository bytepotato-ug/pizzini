//! The times of the last chain refresh serves per contact (`pizzini_client_core::chain_refresh`), one `meta` row each:
//! key `chain_refresh.<identity hex>`, value the serve times as 8 byte big endian milliseconds. Kept in `meta` so no schema
//! change is needed; a row of a contact that is gone is deleted by the next commit.

use rusqlite::{params, Connection};

use crate::error::Result;
use crate::repo::{meta_get, meta_put, ms};

const PREFIX: &str = "chain_refresh.";

fn key(identity: &[u8]) -> String {
    let mut k = String::with_capacity(PREFIX.len() + identity.len() * 2);
    k.push_str(PREFIX);
    for b in identity {
        k.push_str(&format!("{b:02x}"));
    }
    k
}

fn encode(times: &[i64]) -> Vec<u8> {
    times
        .iter()
        .flat_map(|t| (*t as u64).to_be_bytes())
        .collect()
}

fn decode(b: &[u8]) -> Vec<i64> {
    b.chunks_exact(8)
        .filter_map(|c| <[u8; 8]>::try_from(c).ok())
        .map(|c| u64::from_be_bytes(c) as i64)
        .collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// The view as milliseconds, sorted by identity, empty histories left out: the form that is compared and stored.
pub fn normalize(view: &[(Vec<u8>, Vec<f64>)]) -> Vec<(Vec<u8>, Vec<i64>)> {
    let mut v: Vec<(Vec<u8>, Vec<i64>)> = view
        .iter()
        .filter(|(_, t)| !t.is_empty())
        .map(|(i, t)| (i.clone(), t.iter().map(|x| ms(*x)).collect()))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// Write `now` over `before` (what the last commit wrote): changed rows are put, rows that are gone are deleted.
pub fn save(
    conn: &Connection,
    before: &[(Vec<u8>, Vec<i64>)],
    now: &[(Vec<u8>, Vec<i64>)],
) -> Result<()> {
    for (identity, times) in now {
        if before.iter().find(|(i, _)| i == identity).map(|(_, t)| t) != Some(times) {
            meta_put(conn, &key(identity), &encode(times))?;
        }
    }
    for (identity, _) in before {
        if !now.iter().any(|(i, _)| i == identity) {
            conn.execute("DELETE FROM meta WHERE key = ?1", params![key(identity)])?;
        }
    }
    Ok(())
}

/// Everything `save` wrote, in the form of [`normalize`].
pub fn load(conn: &Connection) -> Result<Vec<(Vec<u8>, Vec<i64>)>> {
    let mut stmt =
        conn.prepare("SELECT key FROM meta WHERE substr(key, 1, ?1) = ?2 ORDER BY key")?;
    let keys: Vec<String> = stmt
        .query_map(params![PREFIX.len() as i64, PREFIX], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    let mut out = Vec::new();
    for k in keys {
        let hex = &k[PREFIX.len()..];
        let Some(identity) = unhex(hex) else { continue };
        if let Some(v) = meta_get(conn, &k)? {
            let times = decode(&v);
            if !times.is_empty() {
                out.push((identity, times));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
