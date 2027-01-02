//! Whether the state of the relay reaches the disk.
//!
//! Every write of a state file and of the chain journal reports its outcome
//! here, under the name of the file. A failure is counted and logged, at most
//! once a minute per file and never with anything about a peer. While the last
//! attempt for any file failed, the health endpoint answers that the relay is
//! degraded; the next successful write of that file ends it.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const LOG_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Default)]
struct File {
    failing: bool,
    logged: Option<Instant>,
}

#[derive(Default)]
pub struct PersistHealth {
    files: Mutex<HashMap<String, File>>,
    failures: AtomicU64,
}

impl PersistHealth {
    /// Take note of one attempt to write `path`. The line to log, if one is due.
    pub fn record<T>(&self, path: &Path, outcome: &io::Result<T>, now: Instant) -> Option<String> {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let file = files.entry(name.clone()).or_default();
        file.failing = outcome.is_err();
        let error = outcome.as_ref().err()?;
        self.failures.fetch_add(1, Ordering::Relaxed);
        if file.logged.is_some_and(|at| now.duration_since(at) < LOG_INTERVAL) {
            return None;
        }
        file.logged = Some(now);
        // Only the kind of the error: its text may carry a path.
        Some(format!("[pizzini-relay] warn: writing {name} failed: {}", error.kind()))
    }

    pub fn degraded(&self) -> bool {
        self.files.lock().unwrap_or_else(|e| e.into_inner()).values().any(|f| f.failing)
    }

    /// Failed attempts since the process started.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// The health of this process.
pub static HEALTH: LazyLock<PersistHealth> = LazyLock::new(PersistHealth::default);

/// Report an attempt to write `path` to [`HEALTH`] and log it if due.
pub fn note<T>(path: &Path, outcome: &io::Result<T>) {
    if let Some(line) = HEALTH.record(path, outcome, Instant::now()) {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_counted_logged_once_a_minute_and_ends_with_the_next_success() {
        let h = PersistHealth::default();
        let (a, b) = (Path::new("/var/lib/x/a.bin"), Path::new("/var/lib/x/b.bin"));
        let bad: io::Result<()> = Err(io::Error::new(io::ErrorKind::PermissionDenied, "/var/lib/x/a.bin"));
        let t = Instant::now();
        let line = h.record(a, &bad, t).expect("the first failure is logged");
        assert!(line.contains("a.bin") && !line.contains("/var/lib"), "{line}");
        assert!(h.record(a, &bad, t + Duration::from_secs(59)).is_none());
        assert!(h.record(b, &bad, t).is_some(), "each file has its own interval");
        assert!(h.record(a, &bad, t + LOG_INTERVAL).is_some());
        assert_eq!(h.failures(), 4);
        assert!(h.degraded());
        h.record(a, &Ok(()), t);
        assert!(h.degraded(), "the other file is still failing");
        h.record(b, &Ok(()), t);
        assert!(!h.degraded());
        assert_eq!(h.failures(), 4);
    }

    /// Both ways to disk report: a whole state file and the chain journal.
    #[test]
    fn a_failed_write_of_a_state_file_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let before = HEALTH.failures();
        assert!(crate::encrypted_file::write_atomic(&dir.path().join("no/such/dir.bin"), b"x").is_err());
        assert!(HEALTH.failures() > before);
        crate::encrypted_file::write_atomic(&dir.path().join("dir.bin"), b"x").unwrap();
    }
}
