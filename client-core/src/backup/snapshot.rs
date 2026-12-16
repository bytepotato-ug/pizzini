//! The snapshot: everything another Pizzini install needs to continue as this one (`Snapshot.swift`, PROTOCOL 21.1), as ONE
//! byte stream cut into 64 KiB chunks. The same stream is carried by a backup file ([`super::file`]) and by a transfer
//! ([`super::transfer`]).
//!
//! ```text
//! stream  = header table{18} files trailer
//! header  = "PZSNAP01" || u32 schema_version || u8 kind (1 transfer, 2 backup, 3 linked device) || u64 created_at_ms || u16 table_count
//! table   = 0x01 || u16 name_len || name || u16 column_count || (u16 len || column name)* || u32 row_count || row*
//! row     = per column: 0x00 NULL | 0x01 i64 | 0x02 u32 len, UTF-8 | 0x03 u32 len, bytes | 0x04 f64 bits
//! files   = 0x03 || u32 file_count || (0x02 || u16 path_len || path || u64 size || bytes)*
//! trailer = 0xFF || SHA-256("pizzini.snapshot.v1" || every byte before the 0xFF)
//! ```
//!
//! The format and every rule live here; the database is behind two small traits, [`SnapshotSource`] (read every table in one
//! transaction) and [`SnapshotTarget`] (write them in one transaction), which `pizzini-storage` implements for its SQLCipher
//! `Store`. Attachment files are behind [`AttachmentSource`] and [`AttachmentSink`].
//!
//! * Export: [`plan`] reads the database and stats the files, [`SnapshotPlan::producer`] then yields the stream chunk by chunk
//!   and ends with the hash the trailer carries.
//! * Import: [`verify`] (pass 1) reads every chunk and checks the trailer with nothing written, [`apply`] (pass 2) parses the
//!   stream and writes everything in ONE transaction, with the attachment files moved into place just before the commit.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use pizzini_crypto_core::DeviceStore;
use sha2::{Digest, Sha256};

use super::error::SnapshotError;
use super::spool::{ChunkIter, ChunkSource};
use super::{ByteReader, PutBe, CHUNK_SIZE, MAXIMUM_TOTAL_LENGTH};

pub const MAGIC: &[u8; 8] = b"PZSNAP01";
pub const TRAILER_DOMAIN: &[u8] = b"pizzini.snapshot.v1";
/// `0xFF` plus the 32 byte hash.
pub const TRAILER_LENGTH: usize = 33;
pub const TAG_TABLE: u8 = 0x01;
pub const TAG_FILE: u8 = 0x02;
pub const TAG_FILES: u8 = 0x03;
pub const TAG_TRAILER: u8 = 0xFF;
/// Length of the fixed header: magic, schema version, kind, created at, table count.
pub const HEADER_LENGTH: usize = 8 + 4 + 1 + 8 + 2;

/// Upper bound of one text or blob value in a snapshot. The largest real value is the libsignal store blob (a few MiB).
pub const MAXIMUM_VALUE_LENGTH: usize = 32 * 1024 * 1024;
pub const MAXIMUM_FILE_SIZE: u64 = 512 * 1024 * 1024;
pub const MAXIMUM_FILES: usize = 100_000;
pub const MAXIMUM_TOTAL_STREAM_LENGTH: u64 = MAXIMUM_TOTAL_LENGTH;

/// What kind of snapshot a stream is (the byte after the schema version).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SnapshotKind {
    Transfer = 1,
    Backup = 2,
    /// The provisioning of a new linked device (PROTOCOL 21.5).
    LinkedDevice = 3,
}

impl SnapshotKind {
    pub fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Transfer),
            2 => Some(Self::Backup),
            3 => Some(Self::LinkedDevice),
            _ => None,
        }
    }
    pub fn raw(self) -> u8 {
        self as u8
    }
}

/// One cell of a row.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// A value a rule writes instead of whatever the stream says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Override {
    Null,
    Int(i64),
}

/// Checks an imported value; the result is what is stored.
pub type Sanitizer = fn(Option<&Value>) -> Value;

/// One table of the snapshot and the rules that apply to it.
#[derive(Debug, Clone, Copy)]
pub struct TableRule {
    pub name: &'static str,
    /// Columns that leave and enter the device with another value.
    pub overrides: &'static [(&'static str, Override)],
    /// Columns whose imported value must pass a check; a value that fails is replaced.
    pub sanitizers: &'static [(&'static str, Sanitizer)],
    /// A column with a millisecond expiry: rows already expired at import time are not restored.
    pub expiry_column: Option<&'static str>,
}

/// The relay host of an imported snapshot: empty (the built in relays) or a canonical v3 onion address, as the app itself
/// requires. Anything else falls back to the built in relays.
pub fn sanitize_relay_host(v: Option<&Value>) -> Value {
    let Some(Value::Text(s)) = v else { return Value::Text(String::new()) };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Value::Text(String::new());
    }
    match crate::fleet::canonical_onion(trimmed) {
        Some(c) if c == trimmed => Value::Text(trimmed.to_string()),
        _ => Value::Text(String::new()),
    }
}

/// The auto lock timeout must be one of the known choices, otherwise five minutes.
pub fn sanitize_auto_lock(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Text(s)) if matches!(s.as_str(), "immediately" | "oneMinute" | "fiveMinutes" | "fifteenMinutes") => {
            Value::Text(s.clone())
        }
        _ => Value::Text("fiveMinutes".to_string()),
    }
}

const NO_OVERRIDES: &[(&str, Override)] = &[];
const CHAIN_OVERRIDES: &[(&str, Override)] =
    &[("outbound_token_chain", Override::Null), ("last_chain_served_at", Override::Null), ("last_bundle_served_at", Override::Null)];

/// Tables that a backup, a transfer and a linked device provisioning leave out on purpose, next to [`TABLES`]. Every table
/// of the schema is in exactly one of the two lists (a test in the storage crate checks that, so a new table has to be
/// decided here). `issued_chains` is the register of the chains this device issued ([`crate::issued`]): a backup is an
/// older state than the relays hold, and a restored register would announce chains that were replaced or revoked since,
/// which makes a blocked contact's chain valid again. The restored install issues new chains instead.
pub const EXCLUDED_TABLES: [&str; 4] = ["meta", "session_refresh_log", "device_backlog", "issued_chains"];

/// What is copied, in dependency order (parents before children), and what is rewritten on the way. The tables of
/// [`EXCLUDED_TABLES`] are deliberately absent.
pub const TABLES: [TableRule; 18] = [
    // The new install runs the rest of onboarding (lock choice, notifications) itself; the screenshot self-test cache belongs
    // to the old device and OS. Relay host and auto lock are checked.
    TableRule {
        name: "settings",
        overrides: &[
            ("biometric_lock_enabled", Override::Int(0)),
            ("onboarding_completed", Override::Int(0)),
            ("qr_block_effective", Override::Null),
            ("qr_block_tested_os_version", Override::Null),
        ],
        sanitizers: &[("relay_host", sanitize_relay_host), ("auto_lock_timeout", sanitize_auto_lock)],
        expiry_column: None,
    },
    TableRule { name: "device_store", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    // Delivery token chain cursors are bound to relay state; the serve timestamps would make the new install skip re-shipping.
    TableRule { name: "contacts", overrides: CHAIN_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "blocked_identities", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "groups", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "group_members", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "group_device_chains", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "group_pending_ops", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "group_op_digests", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "messages", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "message_reactions", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "outbox", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "held_messages", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    // Linked devices. A device other than 1 of a contact keeps its session but loses the relay bound chain state.
    TableRule { name: "device_lists", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "linked_devices", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "device_peers", overrides: CHAIN_OVERRIDES, sanitizers: &[], expiry_column: None },
    TableRule { name: "action_tombstones", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: Some("expires_at") },
    TableRule { name: "action_pending", overrides: NO_OVERRIDES, sanitizers: &[], expiry_column: Some("expires_at") },
];

/// Tables whose rows decide that an install is not empty (everything a snapshot carries except `settings` and `device_store`,
/// which a fresh install writes itself).
pub const EMPTY_INSTALL_TABLES: [&str; 7] =
    ["contacts", "groups", "messages", "outbox", "blocked_identities", "action_tombstones", "action_pending"];

pub fn table_rule(name: &str) -> Option<&'static TableRule> {
    TABLES.iter().find(|t| t.name == name)
}

/// An attachment path as stored in `messages.attachment_sandbox_path`: `incoming|outgoing/<directory>/<file>`, three clean
/// components. Anything else is refused on import.
pub fn is_valid_attachment_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() != 3 || !(parts[0] == "incoming" || parts[0] == "outgoing") {
        return false;
    }
    parts.iter().all(|p| !(p.is_empty() || *p == "." || *p == ".." || p.len() > 255 || p.contains('\0') || p.contains('\\')))
}

/// Room needed for a stream of `length` bytes: the spool or staging copy plus the final copy, and a margin for the database.
pub fn required_space(length: u64) -> u64 {
    length.wrapping_mul(2).wrapping_add(16 * 1024 * 1024)
}

// ---------------------------------------------------------------------------------------------------------------------
// What the platform provides
// ---------------------------------------------------------------------------------------------------------------------

/// Receives the rows of one table in order.
pub trait RowVisitor {
    fn columns(&mut self, columns: &[String]) -> Result<(), SnapshotError>;
    fn row(&mut self, row: &[Value]) -> Result<(), SnapshotError>;
}

/// Reads tables inside one read transaction.
pub trait TableReader {
    /// `SELECT * FROM <table>` (or `sql` when given: a provisioning narrows what is exported). The visitor sees the column
    /// names first, also for a table without rows, then every row.
    fn read_table(&mut self, table: &str, sql: Option<&str>, visitor: &mut dyn RowVisitor) -> Result<(), SnapshotError>;
}

/// The database a snapshot is read from.
pub trait SnapshotSource {
    /// The schema version of the database (`PRAGMA user_version`).
    fn schema_version(&mut self) -> Result<u32, SnapshotError>;
    /// Run `f` inside ONE read transaction, so the tables agree with each other.
    fn read_transaction(
        &mut self,
        f: &mut dyn FnMut(&mut dyn TableReader) -> Result<(), SnapshotError>,
    ) -> Result<(), SnapshotError>;
}

/// The database a snapshot is written into, in ONE transaction.
pub trait SnapshotTarget {
    fn schema_version(&mut self) -> Result<u32, SnapshotError>;
    /// `BEGIN IMMEDIATE`.
    fn begin(&mut self) -> Result<(), SnapshotError>;
    fn count_rows(&mut self, table: &str) -> Result<i64, SnapshotError>;
    /// `DELETE FROM` each table, in the order given.
    fn clear_tables(&mut self, tables: &[&str]) -> Result<(), SnapshotError>;
    /// The columns the local table has.
    fn local_columns(&mut self, table: &str) -> Result<Vec<String>, SnapshotError>;
    /// Start inserting into `table` with exactly these columns (all of them exist locally, the rest take their defaults).
    fn begin_table(&mut self, table: &str, columns: &[String]) -> Result<(), SnapshotError>;
    fn insert(&mut self, row: &[Value]) -> Result<(), SnapshotError>;
    /// The `blob` of the imported `device_store` row, if any.
    fn device_store_blob(&mut self) -> Result<Option<Vec<u8>>, SnapshotError>;
    fn commit(&mut self) -> Result<(), SnapshotError>;
    fn rollback(&mut self);
}

/// Attachment files the exporter reads.
pub trait AttachmentSource: Send + Sync {
    /// The size of the regular file at `rel` (`incoming|outgoing/<dir>/<file>` below the attachment root), `None` if it does
    /// not exist or is not a regular file.
    fn file_size(&self, rel: &str) -> Option<u64>;
    fn open(&self, rel: &str) -> std::io::Result<Box<dyn Read + Send>>;
}

/// Attachment files the importer writes: staged first, moved into place just before the database commit.
pub trait AttachmentSink {
    /// Free bytes on the volume the files land on, `None` when unknown (unknown is not a reason to refuse: the import is atomic).
    fn free_space(&self) -> Option<u64>;
    fn begin_import(&mut self) -> std::io::Result<()>;
    /// Stage the file `rel` of `size` bytes read from `data`.
    fn stage(&mut self, rel: &str, size: u64, data: &mut dyn Read) -> std::io::Result<()>;
    /// Move every staged file to its final place (replacing a file already there). Remembers what moved.
    fn place_staged(&mut self) -> std::io::Result<()>;
    /// After a failed import: remove what was moved and the staging area.
    fn abort_import(&mut self);
    /// After a committed import: remove the staging area.
    fn finish_import(&mut self);
}

/// How a provisioning (PROTOCOL 21.5, snapshot kind 3) reshapes the export. The linked device code implements it.
pub trait Provisioning {
    /// A replacement `SELECT` for `table`, or `None` for `SELECT *`.
    fn select_sql(&self, table: &str, now_ms: u64) -> Option<String>;
    /// Columns written with another value, on top of the fixed rules.
    fn extra_overrides(&self, table: &str) -> Vec<(&'static str, Override)>;
    /// Rows written in addition to the selected ones, in the column order of the table. Cells are not rewritten.
    fn synthetic_rows(&self, table: &str, now_ms: u64) -> Vec<Vec<Value>>;
}

// ---------------------------------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------------------------------

/// The libsignal store blob as it leaves this device: without the device's own device key (`Session.exportBlob`).
pub fn export_device_store_blob(blob: &[u8]) -> Result<Vec<u8>, SnapshotError> {
    let mut store = DeviceStore::from_serialized(blob).map_err(|_| SnapshotError::Storage("device store export".into()))?;
    store.serialize_export().map_err(|_| SnapshotError::Storage("device store export".into()))
}

fn encode_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => out.push(0x00),
        Value::Int(i) => {
            out.push(0x01);
            out.put_u64(*i as u64);
        }
        Value::Real(f) => {
            out.push(0x04);
            out.put_u64(f.to_bits());
        }
        Value::Text(s) => {
            out.push(0x02);
            out.put_u32(s.len() as u32);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Blob(b) => {
            out.push(0x03);
            out.put_u32(b.len() as u32);
            out.extend_from_slice(b);
        }
    }
}

/// A prepared export: the exact length is known before the first byte is produced (the backup header and the transfer BEGIN
/// frame carry it).
#[derive(Debug, Clone)]
pub struct SnapshotPlan {
    kind: SnapshotKind,
    total_length: u64,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone)]
enum Segment {
    Memory(Vec<u8>),
    File { rel: String, size: u64 },
}

impl SnapshotPlan {
    pub fn kind(&self) -> SnapshotKind {
        self.kind
    }
    /// The exact length of the stream in bytes, trailer included.
    pub fn total_length(&self) -> u64 {
        self.total_length
    }
    pub fn chunk_count(&self) -> u32 {
        self.total_length.div_ceil(CHUNK_SIZE as u64) as u32
    }
    /// The stream, chunk by chunk. Reads the attachment files through `files` as it goes.
    pub fn producer(&self, files: Arc<dyn AttachmentSource>) -> SnapshotProducer {
        SnapshotProducer {
            segments: self.segments.iter().cloned().collect(),
            files,
            current: None,
            hasher: {
                let mut h = Sha256::new();
                h.update(TRAILER_DOMAIN);
                h
            },
            buffer: Vec::new(),
            produced: 0,
            total: self.total_length,
            data_done: false,
            hash: None,
        }
    }
}

/// Yields the stream of a [`SnapshotPlan`] in chunks of exactly 64 KiB (the last one shorter, never empty).
pub struct SnapshotProducer {
    segments: VecDeque<Segment>,
    files: Arc<dyn AttachmentSource>,
    current: Option<(Box<dyn Read + Send>, u64)>,
    hasher: Sha256,
    buffer: Vec<u8>,
    produced: u64,
    total: u64,
    data_done: bool,
    hash: Option<[u8; 32]>,
}

impl SnapshotProducer {
    /// The SHA-256 the trailer carries (the "total hash"). `Some` once the last chunk was returned.
    pub fn hash(&self) -> Option<[u8; 32]> {
        self.hash
    }

    fn push(&mut self, bytes: &[u8]) {
        self.produced += bytes.len() as u64;
        self.buffer.extend_from_slice(bytes);
    }

    fn pull_more(&mut self) -> Result<(), SnapshotError> {
        if let Some((reader, left)) = self.current.as_mut() {
            if *left > 0 {
                let want = (*left).min(256 * 1024) as usize;
                let mut part = vec![0u8; want];
                let n = reader.read(&mut part).map_err(|_| SnapshotError::SourceChanged)?;
                if n == 0 {
                    return Err(SnapshotError::SourceChanged);
                }
                part.truncate(n);
                *left -= n as u64;
                self.hasher.update(&part);
                self.push(&part);
                return Ok(());
            }
            // The file must not have grown either: the plan promised `size`.
            let mut extra = [0u8; 1];
            if reader.read(&mut extra).map_err(|_| SnapshotError::SourceChanged)? != 0 {
                return Err(SnapshotError::SourceChanged);
            }
            self.current = None;
            return Ok(());
        }
        match self.segments.pop_front() {
            Some(Segment::Memory(data)) => {
                self.hasher.update(&data);
                self.push(&data);
            }
            Some(Segment::File { rel, size }) => {
                let reader = self.files.open(&rel).map_err(|_| SnapshotError::SourceChanged)?;
                self.current = Some((reader, size));
            }
            None => {
                let digest: [u8; 32] = self.hasher.clone().finalize().into();
                let mut trailer = Vec::with_capacity(TRAILER_LENGTH);
                trailer.push(TAG_TRAILER);
                trailer.extend_from_slice(&digest);
                self.push(&trailer);
                self.hash = Some(digest);
                self.data_done = true;
                if self.produced != self.total {
                    return Err(SnapshotError::SourceChanged);
                }
            }
        }
        Ok(())
    }

    /// The next chunk, or `None` after the last.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SnapshotError> {
        loop {
            if self.buffer.len() >= CHUNK_SIZE {
                let rest = self.buffer.split_off(CHUNK_SIZE);
                return Ok(Some(std::mem::replace(&mut self.buffer, rest)));
            }
            if !self.data_done {
                self.pull_more()?;
                continue;
            }
            if !self.buffer.is_empty() {
                return Ok(Some(std::mem::take(&mut self.buffer)));
            }
            return Ok(None);
        }
    }
}

struct TableCollector<'a> {
    columns: Vec<String>,
    rows: Vec<u8>,
    row_count: u32,
    overrides: HashMap<&'static str, Override>,
    device_store: bool,
    attachment_paths: &'a mut Vec<String>,
}

impl RowVisitor for TableCollector<'_> {
    fn columns(&mut self, columns: &[String]) -> Result<(), SnapshotError> {
        self.columns = columns.to_vec();
        Ok(())
    }

    fn row(&mut self, row: &[Value]) -> Result<(), SnapshotError> {
        if row.len() != self.columns.len() {
            return Err(SnapshotError::Malformed("row shape".into()));
        }
        for (i, cell) in row.iter().enumerate() {
            let name = self.columns[i].as_str();
            if let Some(o) = self.overrides.get(name) {
                match o {
                    Override::Null => self.rows.push(0x00),
                    Override::Int(v) => encode_value(&mut self.rows, &Value::Int(*v)),
                }
                continue;
            }
            match cell {
                // The libsignal store leaves this device without its own device key: the new install makes one. The list
                // key stays (a restored primary keeps publishing).
                Value::Blob(b) if self.device_store && name == "blob" => {
                    encode_value(&mut self.rows, &Value::Blob(export_device_store_blob(b)?));
                }
                other => encode_value(&mut self.rows, other),
            }
            if name == "attachment_sandbox_path" {
                if let Value::Text(p) = cell {
                    self.attachment_paths.push(p.clone());
                }
            }
        }
        self.row_count += 1;
        Ok(())
    }
}

/// Read the database (one transaction, so the tables agree with each other) and stat the attachment files. Attachment files
/// that no longer exist are simply not included.
pub fn plan(
    source: &mut dyn SnapshotSource,
    files: &dyn AttachmentSource,
    kind: SnapshotKind,
    now_ms: u64,
    provisioning: Option<&dyn Provisioning>,
) -> Result<SnapshotPlan, SnapshotError> {
    let schema = source.schema_version()?;
    let mut memory = Vec::new();
    memory.extend_from_slice(MAGIC);
    memory.put_u32(schema);
    memory.push(kind.raw());
    memory.put_u64(now_ms);
    memory.put_u16(TABLES.len() as u16);
    let mut attachment_paths: Vec<String> = Vec::new();

    let mut body = Vec::new();
    source.read_transaction(&mut |reader| {
        body.clear();
        attachment_paths.clear();
        for table in &TABLES {
            let sql = provisioning.and_then(|p| p.select_sql(table.name, now_ms));
            let mut overrides: HashMap<&'static str, Override> = table.overrides.iter().copied().collect();
            if let Some(p) = provisioning {
                for (k, v) in p.extra_overrides(table.name) {
                    overrides.insert(k, v);
                }
            }
            let mut collector = TableCollector {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                overrides,
                device_store: table.name == "device_store",
                attachment_paths: &mut attachment_paths,
            };
            reader.read_table(table.name, sql.as_deref(), &mut collector)?;
            // Rows a provisioning adds itself (in the column order of the table).
            if let Some(p) = provisioning {
                for row in p.synthetic_rows(table.name, now_ms) {
                    if row.len() != collector.columns.len() {
                        return Err(SnapshotError::Malformed("provisioning row shape".into()));
                    }
                    for cell in &row {
                        encode_value(&mut collector.rows, cell);
                    }
                    collector.row_count += 1;
                }
            }
            body.push(TAG_TABLE);
            body.put_u16(table.name.len() as u16);
            body.extend_from_slice(table.name.as_bytes());
            body.put_u16(collector.columns.len() as u16);
            for c in &collector.columns {
                body.put_u16(c.len() as u16);
                body.extend_from_slice(c.as_bytes());
            }
            body.put_u32(collector.row_count);
            body.extend_from_slice(&collector.rows);
        }
        Ok(())
    })?;
    memory.extend_from_slice(&body);

    // Attachment files the chat rows point at (deduplicated, validated, existing).
    let mut file_list: Vec<(String, u64)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for rel in &attachment_paths {
        if !is_valid_attachment_path(rel) || !seen.insert(rel.clone()) {
            continue;
        }
        let Some(size) = files.file_size(rel) else { continue };
        if size > MAXIMUM_FILE_SIZE {
            continue;
        }
        file_list.push((rel.clone(), size));
        if file_list.len() > MAXIMUM_FILES {
            return Err(SnapshotError::TooLarge);
        }
    }

    memory.push(TAG_FILES);
    memory.put_u32(file_list.len() as u32);
    let mut total = memory.len() as u64;
    let mut segments = vec![Segment::Memory(memory)];
    for (rel, size) in file_list {
        let mut head = vec![TAG_FILE];
        head.put_u16(rel.len() as u16);
        head.extend_from_slice(rel.as_bytes());
        head.put_u64(size);
        total += head.len() as u64 + size;
        segments.push(Segment::Memory(head));
        segments.push(Segment::File { rel, size });
    }
    total += TRAILER_LENGTH as u64;
    if total > MAXIMUM_TOTAL_STREAM_LENGTH {
        return Err(SnapshotError::TooLarge);
    }
    Ok(SnapshotPlan { kind, total_length: total, segments })
}

// ---------------------------------------------------------------------------------------------------------------------
// Import
// ---------------------------------------------------------------------------------------------------------------------

/// What pass 1 learned about a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSummary {
    pub kind: SnapshotKind,
    pub schema_version: u32,
    pub created_at_ms: u64,
    pub total_length: u64,
    pub chunk_count: usize,
    /// SHA-256 carried by the trailer.
    pub hash: [u8; 32],
}

/// Pass 1: read every chunk, check the shape of the stream at both ends and the total hash. Nothing is written anywhere.
pub fn verify(source: &dyn ChunkSource) -> Result<SnapshotSummary, SnapshotError> {
    let mut it = source.make_iterator()?;
    let mut hasher = Sha256::new();
    hasher.update(TRAILER_DOMAIN);
    let mut tail: Vec<u8> = Vec::new();
    let mut header: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    let mut chunks = 0usize;
    while let Some(chunk) = it.next_chunk()? {
        chunks += 1;
        total += chunk.len() as u64;
        if total > MAXIMUM_TOTAL_STREAM_LENGTH {
            return Err(SnapshotError::TooLarge);
        }
        if header.len() < HEADER_LENGTH {
            let need = HEADER_LENGTH - header.len();
            header.extend_from_slice(&chunk[..need.min(chunk.len())]);
        }
        // Hold back the last `TRAILER_LENGTH` bytes: they are the digest itself.
        tail.extend_from_slice(&chunk);
        if tail.len() > TRAILER_LENGTH {
            let cut = tail.len() - TRAILER_LENGTH;
            hasher.update(&tail[..cut]);
            tail.drain(..cut);
        }
    }
    if header.len() < HEADER_LENGTH || &header[..8] != MAGIC {
        return Err(SnapshotError::NotASnapshot);
    }
    if tail.len() != TRAILER_LENGTH || tail[0] != TAG_TRAILER {
        return Err(SnapshotError::Malformed("missing trailer".into()));
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if digest[..] != tail[1..] {
        return Err(SnapshotError::HashMismatch);
    }
    let mut r = ByteReader::new(&header);
    let bad = || SnapshotError::Malformed("header".into());
    r.take(8).ok_or_else(bad)?;
    let schema = r.u32().ok_or_else(bad)?;
    let kind = SnapshotKind::from_raw(r.u8().ok_or_else(bad)?).ok_or_else(|| SnapshotError::Malformed("kind".into()))?;
    let created = r.u64().ok_or_else(bad)?;
    Ok(SnapshotSummary { kind, schema_version: schema, created_at_ms: created, total_length: total, chunk_count: chunks, hash: digest })
}

/// Pull style byte reader over a chunk iterator.
struct StreamReader {
    iter: Box<dyn ChunkIter>,
    buffer: Vec<u8>,
    position: usize,
}

impl StreamReader {
    fn new(iter: Box<dyn ChunkIter>) -> Self {
        Self { iter, buffer: Vec::new(), position: 0 }
    }

    fn fill(&mut self, n: usize) -> Result<(), SnapshotError> {
        while self.buffer.len() - self.position < n {
            let Some(next) = self.iter.next_chunk()? else { return Err(SnapshotError::Malformed("stream ends early".into())) };
            if self.position > 0 {
                self.buffer.drain(..self.position);
                self.position = 0;
            }
            self.buffer.extend_from_slice(&next);
        }
        Ok(())
    }

    fn read(&mut self, n: usize) -> Result<Vec<u8>, SnapshotError> {
        self.fill(n)?;
        let out = self.buffer[self.position..self.position + n].to_vec();
        self.position += n;
        Ok(out)
    }

    fn read_into(&mut self, out: &mut [u8]) -> Result<(), SnapshotError> {
        self.fill(out.len())?;
        out.copy_from_slice(&self.buffer[self.position..self.position + out.len()]);
        self.position += out.len();
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, SnapshotError> {
        Ok(self.read(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, SnapshotError> {
        let b = self.read(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, SnapshotError> {
        let b = self.read(4)?;
        Ok(u32::from_be_bytes(b.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, SnapshotError> {
        let b = self.read(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    /// True if no byte is left (after the trailer).
    fn at_end(&mut self) -> Result<bool, SnapshotError> {
        if self.buffer.len() - self.position > 0 {
            return Ok(false);
        }
        Ok(self.iter.next_chunk()?.is_none())
    }
}

/// Feeds `count` bytes of the stream to a file being staged. Errors of the stream are kept, the I/O error only says "failed".
struct StreamFile<'a> {
    reader: &'a mut StreamReader,
    left: u64,
    error: Option<SnapshotError>,
}

impl Read for StreamFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.left).min(256 * 1024) as usize;
        match self.reader.read_into(&mut buf[..n]) {
            Ok(()) => {
                self.left -= n as u64;
                Ok(n)
            }
            Err(e) => {
                self.error = Some(e);
                Err(std::io::Error::other("snapshot stream"))
            }
        }
    }
}

/// How an import is run.
#[derive(Debug, Clone, Copy)]
pub struct ApplyOptions {
    /// "Now" for the expiry rule of the action ledger.
    pub now_ms: i64,
    /// Restore a backup that predates device keys although that renews the list key (the user said yes).
    pub accept_new_list_key: bool,
}

/// Pass 2: parse the (already verified) stream and write it into `target` in one transaction. Attachment files are staged,
/// moved into place just before the commit and removed again on any failure, so either everything is imported or nothing is.
///
/// The target must be an empty install (no contacts, groups or messages).
pub fn apply(
    source: &dyn ChunkSource,
    summary: &SnapshotSummary,
    target: &mut dyn SnapshotTarget,
    files: &mut dyn AttachmentSink,
    opts: ApplyOptions,
) -> Result<SnapshotSummary, SnapshotError> {
    let app_schema = target.schema_version()?;
    if summary.schema_version > app_schema {
        return Err(SnapshotError::NewerThanApp { snapshot: summary.schema_version, app: app_schema });
    }
    // The import stages every attachment file next to the final folder and then writes the database: about twice the size.
    if let Some(free) = files.free_space() {
        if free < required_space(summary.total_length) {
            return Err(SnapshotError::NotEnoughSpace);
        }
    }
    let mut reader = StreamReader::new(source.make_iterator()?);
    if reader.read(8)? != MAGIC {
        return Err(SnapshotError::NotASnapshot);
    }
    reader.u32()?;
    reader.u8()?;
    reader.u64()?;
    let table_count = reader.u16()? as usize;
    // A snapshot written by an older app has fewer tables (every table added since is simply absent and stays empty); one
    // from the same schema must have all of them. More tables than this app knows can only come from a forged stream.
    let same_schema = summary.schema_version == app_schema;
    if table_count > TABLES.len() || (same_schema && table_count != TABLES.len()) {
        return Err(SnapshotError::Malformed("table count".into()));
    }

    files.begin_import().map_err(|_| SnapshotError::Storage("staging".into()))?;
    if let Err(e) = target.begin() {
        files.abort_import();
        return Err(e);
    }
    let result = import_body(&mut reader, table_count, summary, target, files, opts);
    match result {
        Ok(()) => {
            // Move the files into place; then commit. A failure here rolls the database back and removes what was moved.
            let placed = files.place_staged().map_err(|_| SnapshotError::Storage("place files".into())).and_then(|()| target.commit());
            match placed {
                Ok(()) => {
                    files.finish_import();
                    Ok(summary.clone())
                }
                Err(e) => {
                    target.rollback();
                    files.abort_import();
                    Err(e)
                }
            }
        }
        Err(e) => {
            target.rollback();
            files.abort_import();
            Err(e)
        }
    }
}

fn import_body(
    reader: &mut StreamReader,
    table_count: usize,
    summary: &SnapshotSummary,
    target: &mut dyn SnapshotTarget,
    files: &mut dyn AttachmentSink,
    opts: ApplyOptions,
) -> Result<(), SnapshotError> {
    for table in EMPTY_INSTALL_TABLES {
        if target.count_rows(table)? > 0 {
            return Err(SnapshotError::NotEmptyInstall);
        }
    }
    // Remove what a fresh install created (its own settings and identity), children before parents.
    let names: Vec<&str> = TABLES.iter().rev().map(|t| t.name).collect();
    target.clear_tables(&names)?;

    let mut seen = std::collections::HashSet::new();
    let mut last_index: i64 = -1;
    for _ in 0..table_count {
        if reader.u8()? != TAG_TABLE {
            return Err(SnapshotError::Malformed("table tag".into()));
        }
        let name_len = reader.u16()? as usize;
        let name = String::from_utf8_lossy(&reader.read(name_len)?).into_owned();
        let (Some(rule), Some(idx)) = (table_rule(&name), TABLES.iter().position(|t| t.name == name)) else {
            return Err(SnapshotError::Malformed("unexpected table".into()));
        };
        if !seen.insert(name.clone()) || idx as i64 <= last_index {
            return Err(SnapshotError::Malformed("unexpected table".into()));
        }
        last_index = idx as i64;
        import_table(rule, reader, target, opts.now_ms)?;
    }
    // A backup from before device keys has no list key. Restoring it makes a NEW one, and every contact that pinned the old
    // one then ignores this account's lists. That is never done silently: the import is rolled back unless the user said yes.
    if !opts.accept_new_list_key {
        if let Some(blob) = target.device_store_blob()? {
            if DeviceStore::blob_lacks_list_key(&blob) {
                return Err(SnapshotError::ListKeyWouldBeRenewed);
            }
        }
    }

    if reader.u8()? != TAG_FILES {
        return Err(SnapshotError::Malformed("files tag".into()));
    }
    let file_count = reader.u32()? as usize;
    if file_count > MAXIMUM_FILES {
        return Err(SnapshotError::TooLarge);
    }
    let mut seen_paths = std::collections::HashSet::new();
    let mut total_file_bytes: u64 = 0;
    for _ in 0..file_count {
        if reader.u8()? != TAG_FILE {
            return Err(SnapshotError::Malformed("file tag".into()));
        }
        let len = reader.u16()? as usize;
        let rel = String::from_utf8_lossy(&reader.read(len)?).into_owned();
        if !is_valid_attachment_path(&rel) || !seen_paths.insert(rel.clone()) {
            return Err(SnapshotError::Malformed("attachment path".into()));
        }
        let size = reader.u64()?;
        total_file_bytes = total_file_bytes.saturating_add(size);
        if size > MAXIMUM_FILE_SIZE || total_file_bytes > summary.total_length {
            return Err(SnapshotError::TooLarge);
        }
        let mut feed = StreamFile { reader, left: size, error: None };
        let staged = files.stage(&rel, size, &mut feed);
        if let Some(e) = feed.error.take() {
            return Err(e);
        }
        staged.map_err(|_| SnapshotError::Storage("staging".into()))?;
        if feed.left != 0 {
            return Err(SnapshotError::Storage("staging".into()));
        }
    }
    // The trailer was verified in pass 1; here only its position matters.
    if reader.u8()? != TAG_TRAILER {
        return Err(SnapshotError::Malformed("trailer tag".into()));
    }
    if reader.read(32)? != summary.hash {
        return Err(SnapshotError::HashMismatch);
    }
    if !reader.at_end()? {
        return Err(SnapshotError::Malformed("data after trailer".into()));
    }
    Ok(())
}

fn import_table(
    rule: &TableRule,
    reader: &mut StreamReader,
    target: &mut dyn SnapshotTarget,
    now_ms: i64,
) -> Result<(), SnapshotError> {
    let col_count = reader.u16()? as usize;
    let mut names: Vec<String> = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let len = reader.u16()? as usize;
        names.push(String::from_utf8_lossy(&reader.read(len)?).into_owned());
    }
    // Every column must exist locally; the local table may have more (an older snapshot): those take their defaults.
    let local: std::collections::HashSet<String> = target.local_columns(rule.name)?.into_iter().collect();
    let unique: std::collections::HashSet<&String> = names.iter().collect();
    if names.is_empty() || !names.iter().all(|n| local.contains(n)) || unique.len() != names.len() {
        return Err(SnapshotError::Malformed(format!("columns of {}", rule.name)));
    }
    target.begin_table(rule.name, &names)?;
    let rows = reader.u32()?;
    let path_column = names.iter().position(|n| n == "attachment_sandbox_path");
    let expiry_index = rule.expiry_column.and_then(|c| names.iter().position(|n| n == c));
    let overrides: HashMap<&str, Override> = rule.overrides.iter().copied().collect();
    let sanitizers: HashMap<&str, Sanitizer> = rule.sanitizers.iter().copied().collect();
    let length = |reader: &mut StreamReader| -> Result<usize, SnapshotError> {
        let n = reader.u32()? as usize;
        if n > MAXIMUM_VALUE_LENGTH {
            return Err(SnapshotError::Malformed("value length".into()));
        }
        Ok(n)
    };
    for _ in 0..rows {
        let mut values: Vec<Value> = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            let tag = reader.u8()?;
            let mut value = match tag {
                0x00 => Value::Null,
                0x01 => Value::Int(reader.u64()? as i64),
                0x02 => {
                    let n = length(reader)?;
                    Value::Text(String::from_utf8_lossy(&reader.read(n)?).into_owned())
                }
                0x03 => {
                    let n = length(reader)?;
                    Value::Blob(reader.read(n)?)
                }
                0x04 => Value::Real(f64::from_bits(reader.u64()?)),
                _ => return Err(SnapshotError::Malformed("value tag".into())),
            };
            if let Some(o) = overrides.get(name.as_str()) {
                value = match o {
                    Override::Null => Value::Null,
                    Override::Int(v) => Value::Int(*v),
                };
            }
            if let Some(check) = sanitizers.get(name.as_str()) {
                value = check(Some(&value));
            }
            if Some(i) == path_column {
                if let Value::Text(s) = &value {
                    if !is_valid_attachment_path(s) {
                        value = Value::Null;
                    }
                }
            }
            values.push(value);
        }
        // Entries that already expired (an old backup's tombstones and pending actions) are not brought back.
        if let Some(e) = expiry_index {
            if let Value::Int(expires) = values[e] {
                if expires <= now_ms {
                    continue;
                }
            }
        }
        target.insert(&values)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// Attachment files in a directory
// ---------------------------------------------------------------------------------------------------------------------

/// The attachment tree as a directory (`<root>/incoming|outgoing/<dir>/<file>`), for export.
#[derive(Debug, Clone)]
pub struct FsAttachmentSource {
    root: PathBuf,
}

impl FsAttachmentSource {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl AttachmentSource for FsAttachmentSource {
    fn file_size(&self, rel: &str) -> Option<u64> {
        if !is_valid_attachment_path(rel) {
            return None;
        }
        let meta = std::fs::symlink_metadata(self.root.join(rel)).ok()?;
        meta.is_file().then_some(meta.len())
    }
    fn open(&self, rel: &str) -> std::io::Result<Box<dyn Read + Send>> {
        if !is_valid_attachment_path(rel) {
            return Err(std::io::Error::other("attachment path"));
        }
        Ok(Box::new(std::fs::File::open(self.root.join(rel))?))
    }
}

/// The attachment tree as a directory, for import: files are staged in a directory next to `root` and moved in at the end.
pub struct FsAttachmentSink {
    root: PathBuf,
    staging_parent: PathBuf,
    staging: Option<PathBuf>,
    staged: Vec<(String, PathBuf)>,
    moved: Vec<PathBuf>,
    free_space: Option<Arc<dyn Fn() -> Option<u64> + Send + Sync>>,
}

impl FsAttachmentSink {
    pub fn new(root: impl Into<PathBuf>, staging_parent: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), staging_parent: staging_parent.into(), staging: None, staged: Vec::new(), moved: Vec::new(), free_space: None }
    }

    /// Tell the sink how much room the volume has (the platform knows: `StatFs` on Android).
    pub fn with_free_space(mut self, f: Arc<dyn Fn() -> Option<u64> + Send + Sync>) -> Self {
        self.free_space = Some(f);
        self
    }
}

impl AttachmentSink for FsAttachmentSink {
    fn free_space(&self) -> Option<u64> {
        self.free_space.as_ref().and_then(|f| f())
    }

    fn begin_import(&mut self) -> std::io::Result<()> {
        let mut name = [0u8; 8];
        use rand::TryRngCore;
        rand::rngs::OsRng.try_fill_bytes(&mut name).map_err(|_| std::io::Error::other("random"))?;
        let dir = self.staging_parent.join(format!("pizzini-import-{}", super::to_hex(&name)));
        std::fs::create_dir_all(&dir)?;
        self.staging = Some(dir);
        self.staged.clear();
        self.moved.clear();
        Ok(())
    }

    fn stage(&mut self, rel: &str, size: u64, data: &mut dyn Read) -> std::io::Result<()> {
        let dir = self.staging.as_ref().ok_or_else(|| std::io::Error::other("no staging"))?;
        let path = dir.join(format!("f{}", self.staged.len()));
        let mut f = std::fs::File::create(&path)?;
        let copied = std::io::copy(&mut data.take(size), &mut f)?;
        f.flush()?;
        if copied != size {
            return Err(std::io::Error::other("short file"));
        }
        self.staged.push((rel.to_string(), path));
        Ok(())
    }

    fn place_staged(&mut self) -> std::io::Result<()> {
        for (rel, from) in std::mem::take(&mut self.staged) {
            let dest = self.root.join(&rel);
            // `rel` is three clean components (checked on the way in), so it cannot leave `root`.
            debug_assert!(Path::new(&rel).components().all(|c| matches!(c, Component::Normal(_))));
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if dest.exists() {
                std::fs::remove_file(&dest)?;
            }
            std::fs::rename(&from, &dest)?;
            self.moved.push(dest);
        }
        Ok(())
    }

    fn abort_import(&mut self) {
        for p in self.moved.drain(..) {
            let _ = std::fs::remove_file(p);
        }
        if let Some(dir) = self.staging.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        self.staged.clear();
    }

    fn finish_import(&mut self) {
        self.moved.clear();
        if let Some(dir) = self.staging.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Helpers for tests and hosts
// ---------------------------------------------------------------------------------------------------------------------

/// Run a whole export into memory: the chunks and the hash. For tests and small snapshots; a backup or a transfer streams.
pub fn export_to_chunks(
    plan: &SnapshotPlan,
    files: Arc<dyn AttachmentSource>,
) -> Result<(Vec<Vec<u8>>, [u8; 32]), SnapshotError> {
    let mut producer = plan.producer(files);
    let mut chunks = Vec::new();
    while let Some(c) = producer.next_chunk()? {
        chunks.push(c);
    }
    Ok((chunks, producer.hash().ok_or(SnapshotError::SourceChanged)?))
}

/// An [`AttachmentSource`] with no files.
pub struct NoAttachments;

impl AttachmentSource for NoAttachments {
    fn file_size(&self, _rel: &str) -> Option<u64> {
        None
    }
    fn open(&self, _rel: &str) -> std::io::Result<Box<dyn Read + Send>> {
        Err(std::io::Error::other("no attachments"))
    }
}

/// An [`AttachmentSink`] that refuses to stage anything (a snapshot without files). Never moves or removes a file.
pub struct NoAttachmentSink;

impl AttachmentSink for NoAttachmentSink {
    fn free_space(&self) -> Option<u64> {
        None
    }
    fn begin_import(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    fn stage(&mut self, _rel: &str, _size: u64, _data: &mut dyn Read) -> std::io::Result<()> {
        Err(std::io::Error::other("no attachment directory"))
    }
    fn place_staged(&mut self) -> std::io::Result<()> {
        Ok(())
    }
    fn abort_import(&mut self) {}
    fn finish_import(&mut self) {}
}
