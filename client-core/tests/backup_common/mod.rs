//! Shared helpers of the backup tests: stores in temporary directories, the fixed database of the golden vectors, JSON dumps,
//! error names (the strings the Swift vector writer uses) and in memory transports that record or damage traffic.
#![allow(dead_code)]

pub mod platforms;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use pizzini_client_core::backup::error::{BackupError, SnapshotError, TransferError};
use pizzini_client_core::backup::snapshot::TABLES;
use pizzini_client_core::backup::transfer::{BoxFut, SecureChannel, Transport};
use pizzini_client_core::backup::{from_hex, to_hex};
use pizzini_storage::Store;
use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};

pub fn sha(d: &[u8]) -> Vec<u8> {
    Sha256::digest(d).to_vec()
}

pub fn hexs(d: &[u8]) -> String {
    to_hex(d)
}

pub fn unhex(s: &str) -> Vec<u8> {
    from_hex(s).expect("hex")
}

pub fn seq(from: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| (from + i) as u8).collect()
}

/// The same formula as the Swift vector writer: `(i * 31 + (i >> 8) + 7) & 0xFF`.
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i.wrapping_mul(31).wrapping_add(i >> 8).wrapping_add(7)) as u8).collect()
}

pub fn open_store(dir: &Path, name: &str, key_byte: u8) -> Store {
    Store::open(&dir.join(format!("{name}.sqlite")), &[key_byte; 32]).expect("open store")
}

pub fn exec(store: &Store, sql: &str) {
    store.with_db(|db| Ok(db.conn().execute_batch(sql)?)).unwrap_or_else(|e| panic!("sql failed: {e}: {sql}"));
}

/// The attachment root with the one file the fixed database refers to.
pub fn attachment_root(dir: &Path, size: usize) -> PathBuf {
    let root = dir.join(format!("att-{size}"));
    let f = root.join("incoming/abc123/photo.jpg");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, pattern(size)).unwrap();
    root
}

/// A JSON dump of every table of the snapshot, as the Swift vector writer makes it.
pub fn dump(store: &Store) -> J {
    store
        .with_db(|db| {
            let conn = db.conn();
            let mut out = serde_json::Map::new();
            for t in TABLES.iter() {
                let mut info = conn.prepare("SELECT name FROM pragma_table_info(?1);")?;
                let cols: Vec<String> = info.query_map([t.name], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
                let mut s = conn.prepare(&format!("SELECT * FROM \"{}\" ORDER BY rowid;", t.name))?;
                let mut rows_out: Vec<J> = Vec::new();
                let mut rows = s.query([])?;
                while let Some(row) = rows.next()? {
                    let mut cells: Vec<J> = Vec::new();
                    for i in 0..cols.len() {
                        use rusqlite::types::ValueRef;
                        cells.push(match row.get_ref(i)? {
                            ValueRef::Null => json!(["n"]),
                            ValueRef::Integer(v) => json!(["i", v]),
                            ValueRef::Real(f) => json!(["r", f.to_bits().to_string()]),
                            ValueRef::Text(t) => json!(["t", String::from_utf8_lossy(t)]),
                            ValueRef::Blob(b) => json!(["b", to_hex(b)]),
                        });
                    }
                    rows_out.push(J::Array(cells));
                }
                out.insert(t.name.to_string(), json!({"columns": cols, "rows": rows_out}));
            }
            Ok(J::Object(out))
        })
        .unwrap()
}

pub fn files_of(root: &Path) -> J {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, to_hex(&sha(&std::fs::read(&p).unwrap())));
            }
        }
    }
    walk(root, root, &mut out);
    json!(out)
}

// ---------------------------------------------------------------------------------------------------------------------
// Error names: the strings of the Swift vector writer
// ---------------------------------------------------------------------------------------------------------------------

pub fn bname(e: &BackupError) -> String {
    match e {
        BackupError::NotABackup => "notABackup".into(),
        BackupError::UnsupportedVersion(v) => format!("unsupportedVersion:{v}"),
        BackupError::MalformedHeader => "malformedHeader".into(),
        BackupError::UnacceptableKdfParameters => "unacceptableKDFParameters".into(),
        BackupError::WrongKeyOrDamaged => "wrongKeyOrDamaged".into(),
        BackupError::ChunkAuthenticationFailed { index } => format!("chunkAuthenticationFailed:{index}"),
        BackupError::Truncated => "truncated".into(),
        BackupError::TrailingData => "trailingData".into(),
        BackupError::ChunkLengthMismatch { index } => format!("chunkLengthMismatch:{index}"),
        BackupError::WriterMisuse => "writerMisuse".into(),
        BackupError::Io(_) => "io".into(),
    }
}

pub fn sname(e: &SnapshotError) -> String {
    match e {
        SnapshotError::NotASnapshot => "notASnapshot".into(),
        SnapshotError::NewerThanApp { snapshot, app } => format!("newerThanApp:{snapshot}:{app}"),
        SnapshotError::Malformed(m) => format!("malformed:{m}"),
        SnapshotError::HashMismatch => "hashMismatch".into(),
        SnapshotError::NotEmptyInstall => "notEmptyInstall".into(),
        SnapshotError::SourceChanged => "sourceChanged".into(),
        SnapshotError::TooLarge => "tooLarge".into(),
        SnapshotError::ChunkOrderViolation => "chunkOrderViolation".into(),
        SnapshotError::Storage(_) => "storage".into(),
        SnapshotError::NotEnoughSpace => "notEnoughSpace".into(),
        SnapshotError::ListKeyWouldBeRenewed => "listKeyWouldBeRenewed".into(),
        SnapshotError::Backup(b) => bname(b),
    }
}

pub fn tname(e: &TransferError) -> String {
    match e {
        TransferError::HandshakeFailed => "handshakeFailed".into(),
        TransferError::FrameAuthenticationFailed => "frameAuthenticationFailed".into(),
        TransferError::FrameTooLarge => "frameTooLarge".into(),
        TransferError::UnexpectedFrame(b) => format!("unexpectedFrame:{b}"),
        TransferError::ConnectionClosed => "connectionClosed".into(),
        TransferError::MalformedFrame => "malformedFrame".into(),
        TransferError::ChunkOutOfOrder => "chunkOutOfOrder".into(),
        TransferError::CountMismatch => "countMismatch".into(),
        TransferError::HashMismatch => "hashMismatch".into(),
        TransferError::PeerRejected(r) => format!("peerRejected:{r}"),
        TransferError::Cancelled => "cancelled".into(),
        TransferError::TimedOut => "timedOut".into(),
        TransferError::NotOnLocalNetwork => "notOnLocalNetwork".into(),
        TransferError::OutcomeUnknown => "outcomeUnknown".into(),
        TransferError::ConfirmationNotSent => "confirmationNotSent".into(),
        TransferError::TooManyAttempts => "tooManyAttempts".into(),
        TransferError::NotEnoughSpace => "notEnoughSpace".into(),
        TransferError::Snapshot(s) => sname(s),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Transports that record or damage traffic
// ---------------------------------------------------------------------------------------------------------------------

type SendHook = Box<dyn Fn(usize, &[u8]) -> Vec<Vec<u8>> + Send + Sync>;

/// Wraps a transport: every `send` goes through the hook (index of the send, bytes), which decides what the peer receives, and
/// is recorded.
pub struct Tap {
    inner: Arc<dyn Transport>,
    hook: Mutex<Option<SendHook>>,
    pub sent: Mutex<Vec<Vec<u8>>>,
    index: Mutex<usize>,
    fail_from: Mutex<Option<usize>>,
}

impl Tap {
    pub fn new(inner: Arc<dyn Transport>) -> Arc<Tap> {
        Arc::new(Tap { inner, hook: Mutex::new(None), sent: Mutex::new(Vec::new()), index: Mutex::new(0), fail_from: Mutex::new(None) })
    }
    pub fn set_hook(&self, hook: Option<SendHook>) {
        *self.hook.lock().unwrap() = hook;
    }
    /// Every send with an index from `n` on fails with `ConnectionClosed` (the line died).
    pub fn fail_sends_from(&self, n: Option<usize>) {
        *self.fail_from.lock().unwrap() = n;
    }
    pub fn sent_count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

impl Transport for Tap {
    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFut<'a, Result<(), TransferError>> {
        Box::pin(async move {
            let i = {
                let mut g = self.index.lock().unwrap();
                let i = *g;
                *g += 1;
                i
            };
            if self.fail_from.lock().unwrap().is_some_and(|n| i >= n) {
                return Err(TransferError::ConnectionClosed);
            }
            self.sent.lock().unwrap().push(data.to_vec());
            let pieces = match self.hook.lock().unwrap().as_ref() {
                Some(h) => h(i, data),
                None => vec![data.to_vec()],
            };
            for p in pieces {
                self.inner.send(&p).await?;
            }
            Ok(())
        })
    }
    fn receive_exact<'a>(&'a self, count: usize) -> BoxFut<'a, Result<Vec<u8>, TransferError>> {
        self.inner.receive_exact(count)
    }
    fn close(&self) {
        self.inner.close()
    }
}

pub const STATIC_PRIVATE: [u8; 32] = [0x41; 32];
pub const INITIATOR_EPHEMERAL: [u8; 32] = [0x42; 32];
pub const RESPONDER_EPHEMERAL: [u8; 32] = [0x43; 32];
pub const SERVICE: &str = "pz-0123456789abcdef";

pub fn fixed_code() -> [u8; 32] {
    seq(1, 32).try_into().unwrap()
}

pub struct Pair {
    pub old: Arc<SecureChannel>,
    pub new: Arc<SecureChannel>,
    pub old_t: Arc<Tap>,
    pub new_t: Arc<Tap>,
}

/// Both ends of an established channel with the fixed keys of the vectors, over recording transports.
pub async fn fixed_channels(new_code: Option<[u8; 32]>) -> Pair {
    let (a, b) = pizzini_client_core::backup::transfer::memory_pair();
    let old_t = Tap::new(a);
    let new_t = Tap::new(b);
    let public = pizzini_client_core::backup::transfer::noise::public_key(&STATIC_PRIVATE);
    let code = fixed_code();
    let nt = new_t.clone();
    let new_task = tokio::spawn(async move {
        SecureChannel::respond(nt, &STATIC_PRIVATE, &new_code.unwrap_or(fixed_code()), SERVICE, Some(RESPONDER_EPHEMERAL)).await
    });
    let old = SecureChannel::initiate(old_t.clone(), &public, &code, SERVICE, Some(INITIATOR_EPHEMERAL)).await.expect("initiate");
    let new = new_task.await.unwrap().expect("respond");
    Pair { old: Arc::new(old), new: Arc::new(new), old_t, new_t }
}
