//! The database side of snapshots, backups and transfers (docs/ANDROID.md stage 4, PROTOCOL 21).
//!
//! The format and every rule live in `pizzini_client_core::backup::snapshot`; this module only reads and writes the SQLCipher
//! tables behind its two traits:
//!
//! * [`Store::export_snapshot_plan`] reads every table of the snapshot in ONE read transaction and returns the plan;
//! * [`Store::import_snapshot`] writes a verified stream in ONE `BEGIN IMMEDIATE` transaction (the attachment files are moved
//!   into place just before the commit) and forgets the shadow, so the next `load_all` reads the imported rows;
//! * [`Store::invalidate_restored_sessions`] is the step after a restored backup (PROTOCOL 11.8, "Restored state is never
//!   used"): every libsignal session is dropped, every contact needs a new one, every group forgets its own sender key chain.

use pizzini_client_core::backup::error::SnapshotError;
use pizzini_client_core::backup::snapshot::{
    self, ApplyOptions, AttachmentSink, AttachmentSource, Provisioning, RowVisitor, SnapshotKind, SnapshotPlan, SnapshotSource,
    SnapshotSummary, SnapshotTarget, TableReader, Value,
};
use pizzini_client_core::backup::spool::ChunkSource;
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params_from_iter, Connection};

use crate::db::Database;
use crate::error::{Error, Result};
use crate::schema;
use crate::store::Store;

fn storage(e: impl std::fmt::Display) -> SnapshotError {
    SnapshotError::Storage(e.to_string())
}

fn value_of(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::Int(i),
        ValueRef::Real(f) => Value::Real(f),
        ValueRef::Text(t) => Value::Text(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::Blob(b.to_vec()),
    }
}

fn sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Int(i) => SqlValue::Integer(*i),
        Value::Real(f) => SqlValue::Real(*f),
        Value::Text(s) => SqlValue::Text(s.clone()),
        Value::Blob(b) => SqlValue::Blob(b.clone()),
    }
}

/// Table and column names come from the fixed table list and from `pragma_table_info`; a stream's column names are checked
/// against the local table before they reach SQL. Quote them anyway.
fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Reads a database as a snapshot source.
pub struct DbSnapshotSource<'a> {
    conn: &'a Connection,
}

impl<'a> DbSnapshotSource<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { conn: db.conn() }
    }
}

struct Reader<'a> {
    conn: &'a Connection,
}

impl TableReader for Reader<'_> {
    fn read_table(&mut self, table: &str, sql: Option<&str>, visitor: &mut dyn RowVisitor) -> std::result::Result<(), SnapshotError> {
        let text;
        let sql = match sql {
            Some(s) => s,
            None => {
                text = format!("SELECT * FROM {};", quote(table));
                &text
            }
        };
        let mut stmt = self.conn.prepare(sql).map_err(storage)?;
        let columns: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
        visitor.columns(&columns)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        let mut cells: Vec<Value> = Vec::with_capacity(columns.len());
        while let Some(row) = rows.next().map_err(storage)? {
            cells.clear();
            for i in 0..columns.len() {
                cells.push(value_of(row.get_ref(i).map_err(storage)?));
            }
            visitor.row(&cells)?;
        }
        Ok(())
    }
}

impl SnapshotSource for DbSnapshotSource<'_> {
    fn schema_version(&mut self) -> std::result::Result<u32, SnapshotError> {
        Ok(schema::user_version(self.conn).map_err(storage)? as u32)
    }

    fn read_transaction(
        &mut self,
        f: &mut dyn FnMut(&mut dyn TableReader) -> std::result::Result<(), SnapshotError>,
    ) -> std::result::Result<(), SnapshotError> {
        self.conn.execute_batch("BEGIN;").map_err(storage)?;
        let result = f(&mut Reader { conn: self.conn });
        // A read transaction: commit and rollback end it the same way; roll back so a failure leaves nothing behind.
        let _ = if result.is_ok() { crate::repo::commit(self.conn) } else { self.conn.execute_batch("ROLLBACK;").map_err(Into::into) };
        result
    }
}

/// Writes a snapshot into a database, in one transaction.
pub struct DbSnapshotTarget<'a> {
    conn: &'a Connection,
    insert_sql: Option<String>,
    begun: bool,
    /// Drop the restored sessions inside the import transaction, right before its commit (a restored backup).
    invalidate: bool,
}

impl<'a> DbSnapshotTarget<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { conn: db.conn(), insert_sql: None, begun: false, invalidate: false }
    }

    /// A target for a snapshot of this kind: a restored backup never keeps its sessions (PROTOCOL 11.8), and dropping them
    /// belongs to the same transaction as the import, so no crash can leave the old ratchets behind.
    pub fn for_kind(db: &'a Database, kind: SnapshotKind) -> Self {
        Self { invalidate: kind == SnapshotKind::Backup, ..Self::new(db) }
    }
}

impl SnapshotTarget for DbSnapshotTarget<'_> {
    fn schema_version(&mut self) -> std::result::Result<u32, SnapshotError> {
        Ok(schema::CURRENT_VERSION as u32)
    }

    fn begin(&mut self) -> std::result::Result<(), SnapshotError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;").map_err(storage)?;
        self.begun = true;
        Ok(())
    }

    fn count_rows(&mut self, table: &str) -> std::result::Result<i64, SnapshotError> {
        self.conn.query_row(&format!("SELECT COUNT(*) FROM {};", quote(table)), [], |r| r.get(0)).map_err(storage)
    }

    fn clear_tables(&mut self, tables: &[&str]) -> std::result::Result<(), SnapshotError> {
        for t in tables {
            self.conn.execute_batch(&format!("DELETE FROM {};", quote(t))).map_err(storage)?;
        }
        Ok(())
    }

    fn local_columns(&mut self, table: &str) -> std::result::Result<Vec<String>, SnapshotError> {
        let mut stmt = self.conn.prepare("SELECT name FROM pragma_table_info(?1);").map_err(storage)?;
        let rows = stmt.query_map([table], |r| r.get::<_, String>(0)).map_err(storage)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(storage)
    }

    fn begin_table(&mut self, table: &str, columns: &[String]) -> std::result::Result<(), SnapshotError> {
        let cols: Vec<String> = columns.iter().map(|c| quote(c)).collect();
        let marks = vec!["?"; columns.len()].join(", ");
        self.insert_sql = Some(format!("INSERT INTO {} ({}) VALUES ({});", quote(table), cols.join(", "), marks));
        Ok(())
    }

    fn insert(&mut self, row: &[Value]) -> std::result::Result<(), SnapshotError> {
        let sql = self.insert_sql.as_ref().ok_or_else(|| storage("insert without a table"))?;
        let mut stmt = self.conn.prepare(sql).map_err(storage)?;
        stmt.execute(params_from_iter(row.iter().map(sql_value))).map_err(storage)?;
        Ok(())
    }

    fn device_store_blob(&mut self) -> std::result::Result<Option<Vec<u8>>, SnapshotError> {
        use rusqlite::OptionalExtension;
        self.conn.query_row("SELECT blob FROM device_store LIMIT 1;", [], |r| r.get::<_, Vec<u8>>(0)).optional().map_err(storage)
    }

    fn commit(&mut self) -> std::result::Result<(), SnapshotError> {
        if self.invalidate {
            // A failure leaves the transaction open on purpose: `apply` calls `rollback` next, and nothing was committed.
            Store::invalidate_in_tx(self.conn).map_err(storage)?;
        }
        // Whatever the outcome the transaction is over: `commit` rolls back a commit that failed and left it open.
        let r = crate::repo::commit(self.conn).map_err(storage);
        self.begun = false;
        r
    }

    fn rollback(&mut self) {
        if self.begun {
            let _ = self.conn.execute_batch("ROLLBACK;");
            self.begun = false;
        }
    }
}

impl Store {
    /// Read the whole snapshot (one read transaction) and stat the attachment files: the plan to produce the stream from.
    /// `provisioning` reshapes the export for a linked device (kind 3).
    pub fn export_snapshot_plan(
        &self,
        files: &dyn AttachmentSource,
        kind: SnapshotKind,
        now_ms: u64,
        provisioning: Option<&dyn Provisioning>,
    ) -> std::result::Result<SnapshotPlan, SnapshotError> {
        self.with_db(|db| {
            let mut source = DbSnapshotSource::new(db);
            Ok(snapshot::plan(&mut source, files, kind, now_ms, provisioning))
        })
        .map_err(storage)?
    }

    /// Pass 2: write a verified stream into this database in ONE transaction, moving the attachment files into place just
    /// before the commit. Either everything is imported or nothing is. The target must be an empty install.
    ///
    /// Afterwards the shadow is cleared; read the imported state with `load_all`.
    pub fn import_snapshot(
        &self,
        source: &dyn ChunkSource,
        summary: &SnapshotSummary,
        files: &mut dyn AttachmentSink,
        opts: ApplyOptions,
    ) -> std::result::Result<SnapshotSummary, SnapshotError> {
        let result = self
            .with_db(|db| {
                let mut target = DbSnapshotTarget::for_kind(db, summary.kind);
                Ok(snapshot::apply(source, summary, &mut target, files, opts))
            })
            .map_err(storage)
            .and_then(|r| r);
        self.reset_shadow();
        result
    }

    /// After a restored backup (PROTOCOL 11.8): drop every libsignal session, including the ones to the own other devices, mark
    /// each contact as needing a new PreKey session, forget the delivery token chain of each contact and device and the own
    /// sender key chain of each group. A dropped session cannot encrypt, so no code path can send with a restored ratchet. One
    /// transaction. [`Store::import_snapshot`] of a backup does all of this inside its own transaction already; this is for
    /// hosts that import by other means.
    pub fn invalidate_restored_sessions(&self) -> Result<()> {
        self.with_db(|db| {
            let conn = db.conn();
            conn.execute_batch("BEGIN IMMEDIATE;")?;
            match Self::invalidate_in_tx(conn) {
                Ok(()) => crate::repo::commit(conn),
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(e)
                }
            }
        })?;
        self.reset_shadow();
        Ok(())
    }

    /// The steps of [`Store::invalidate_restored_sessions`] inside a transaction the caller has opened and ends: no BEGIN and no
    /// COMMIT here, so the import and the fail-safe can make them part of their own.
    pub(crate) fn invalidate_in_tx(conn: &Connection) -> Result<()> {
        let mut stmt = conn.prepare("SELECT identity_pub FROM contacts;")?;
        let peers: Vec<Vec<u8>> = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?.collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        if let Some(blob) = crate::repo::load_device_store(conn)? {
            let dropped = pizzini_client_core::backup::restore::drop_restored_sessions(&blob, &peers)
                .map_err(|_| Error::Invalid("the restored device store could not be read"))?;
            conn.execute("UPDATE device_store SET blob = ?1", [dropped])?;
        }
        // The group column keeps the version marker (a trailing byte 3 behind whole 33 byte recipients, see `repo.rs`): a group
        // is on one version for good, and without the marker it would fall back to version 2 and refuse every later operation.
        conn.execute_batch(
            "UPDATE contacts SET session_established = 0, outbound_token_chain = NULL;
             UPDATE device_peers SET session_established = 0, outbound_token_chain = NULL, last_chain_served_at = NULL, last_bundle_served_at = NULL;
             UPDATE groups SET my_current_distribution_id = NULL, sent_since_rotation = 0,
                 my_skdm_recipients = CASE WHEN length(my_skdm_recipients) % 33 = 1 AND substr(my_skdm_recipients, -1, 1) = x'03' THEN x'03' ELSE x'' END;",
        )?;
        Ok(())
    }
}
