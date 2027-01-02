//! Writing a store to disk without holding its lock.
//!
//! A store used to be serialized, encrypted and written (with two fsyncs)
//! while its async mutex was held, on a runtime thread. A slow disk or a
//! full offline pool therefore kept every task that needed the same lock
//! waiting, and the runtime thread with it. A flush now has three steps:
//! a short look under the lock that clears the dirty flag and takes a
//! snapshot of the state (`Flushable::begin_flush`), then, with the lock
//! released, serialization, encryption and the atomic file replacement on a
//! blocking thread (`WriteJob::run`).
//!
//! Writes of one file are ordered by a generation number taken together with
//! the snapshot: a job whose generation is older than the one last written is
//! skipped, so a slow job can never put an older state over a newer one (the
//! drop-flush of a store and a job still running on a blocking thread may
//! overlap).

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use crate::encrypted_file;

/// Hands out generations for the writes of one file and remembers the last
/// one that reached the disk.
pub struct WriteOrder {
    last_written: Arc<StdMutex<u64>>,
    issued: AtomicU64,
    /// Tests: how long each job waits before it writes, standing in for a slow disk.
    #[cfg(test)]
    delay_ms: AtomicU64,
}

impl WriteOrder {
    pub fn new() -> Self {
        Self {
            last_written: Arc::new(StdMutex::new(0)),
            issued: AtomicU64::new(0),
            #[cfg(test)]
            delay_ms: AtomicU64::new(0),
        }
    }

    /// Tests: make every job from now on take `ms` longer, as a slow disk would.
    #[cfg(test)]
    pub fn set_delay_ms(&self, ms: u64) {
        self.delay_ms.store(ms, Ordering::SeqCst);
    }

    /// A job that writes the document `render` produces. `render` runs on the
    /// thread that runs the job and only sees what it captured, so it must own
    /// a snapshot, not borrow the store.
    pub fn job(
        &self,
        path: PathBuf,
        key: [u8; encrypted_file::KEY_LEN],
        aad: &'static [u8],
        render: impl FnOnce(&mut Vec<u8>) -> io::Result<()> + Send + 'static,
    ) -> WriteJob {
        WriteJob {
            path,
            key,
            aad,
            generation: self.issued.fetch_add(1, Ordering::SeqCst) + 1,
            last_written: self.last_written.clone(),
            render: Box::new(render),
            #[cfg(test)]
            delay_ms: self.delay_ms.load(Ordering::SeqCst),
        }
    }
}

/// One write of one store file, ready to run off the store's lock.
pub struct WriteJob {
    path: PathBuf,
    key: [u8; encrypted_file::KEY_LEN],
    aad: &'static [u8],
    generation: u64,
    last_written: Arc<StdMutex<u64>>,
    render: Box<dyn FnOnce(&mut Vec<u8>) -> io::Result<()> + Send>,
    #[cfg(test)]
    delay_ms: u64,
}

impl WriteJob {
    /// Serialize, encrypt and replace the file. Blocks: call it from a blocking
    /// thread (or from a test). The lock on the generation is held for the
    /// whole write, which is what keeps two writes of one file in order.
    pub fn run(self) -> io::Result<()> {
        let mut last = self.last_written.lock().unwrap_or_else(|e| e.into_inner());
        if self.generation <= *last {
            return Ok(());
        }
        #[cfg(test)]
        std::thread::sleep(std::time::Duration::from_millis(self.delay_ms));
        // The nonce goes in front of the document, so the document is sealed
        // where it was written instead of being copied into a second buffer.
        let mut buf = vec![0u8; encrypted_file::NONCE_LEN];
        let sealed = (self.render)(&mut buf).and_then(|()| encrypted_file::seal_in_place(&self.key, &mut buf, self.aad));
        if sealed.is_err() {
            crate::persist_health::note(&self.path, &sealed);
        }
        sealed?;
        encrypted_file::write_atomic(&self.path, &buf)?;
        *last = self.generation;
        Ok(())
    }
}

/// A store that can be written without its lock.
pub trait Flushable {
    /// If something changed since the last write: clear the dirty flag and
    /// return the job that writes the current state. Cheap, called under the lock.
    fn begin_flush(&mut self) -> Option<WriteJob>;
    /// The job failed: the state it carried is not on disk, so try again at the
    /// next flush.
    fn flush_failed(&mut self);
}

/// Flush `store` without holding its lock during the file work.
pub async fn flush_off_lock<S: Flushable + Send + 'static>(store: &tokio::sync::Mutex<S>) {
    let Some(job) = store.lock().await.begin_flush() else { return };
    let path = job.path.clone();
    match tokio::task::spawn_blocking(move || job.run()).await {
        // A job that ran has reported its own outcome.
        Ok(Ok(())) => return,
        Ok(Err(_)) => {}
        Err(e) => crate::persist_health::note::<()>(&path, &Err(io::Error::other(e))),
    }
    store.lock().await.flush_failed();
}

/// Tests of the stores: flush `store` (whose writes the caller made slow) and
/// check that its lock stays free while the file is written.
#[cfg(test)]
pub async fn assert_lock_free_during_flush<S: Flushable + Send + 'static>(store: S, name: &str) -> S {
    let store = Arc::new(tokio::sync::Mutex::new(store));
    let flushing = {
        let store = store.clone();
        tokio::spawn(async move { flush_off_lock(&store).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    drop(store.lock().await);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(100),
        "the {name} lock waited for the disk: {:?}",
        started.elapsed()
    );
    flushing.await.unwrap();
    Arc::try_unwrap(store).ok().expect("flush task finished").into_inner()
}

/// Run blocking work (a journal fsync, a snapshot write) that has to happen
/// while an async lock is held. On the multi-threaded runtime the worker is
/// handed over so other tasks keep running during the wait; on a
/// current-thread runtime (tests) the work just runs.
pub fn blocking<R>(work: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(work),
        _ => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const KEY: [u8; encrypted_file::KEY_LEN] = [7u8; encrypted_file::KEY_LEN];
    const AAD: &[u8] = b"pizzini.relay.test.v1";

    fn read(path: &std::path::Path) -> Vec<u8> {
        let bytes = std::fs::read(path).unwrap();
        encrypted_file::decrypt_with_aad(&KEY, &bytes, AAD).unwrap()
    }

    #[test]
    fn a_sealed_document_opens_with_the_normal_decrypt_and_only_with_its_aad() {
        let mut buf = vec![0u8; encrypted_file::NONCE_LEN];
        buf.extend_from_slice(b"the document");
        encrypted_file::seal_in_place(&KEY, &mut buf, AAD).unwrap();
        assert_eq!(encrypted_file::decrypt_with_aad(&KEY, &buf, AAD).unwrap(), b"the document");
        assert!(encrypted_file::decrypt_with_aad(&KEY, &buf, b"other").is_err());
        assert_ne!(&buf[encrypted_file::NONCE_LEN..encrypted_file::NONCE_LEN + 12], b"the document");
    }

    #[test]
    fn an_older_job_never_overwrites_a_newer_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        let order = WriteOrder::new();
        let older = order.job(path.clone(), KEY, AAD, |b| {
            b.extend_from_slice(b"older");
            Ok(())
        });
        let newer = order.job(path.clone(), KEY, AAD, |b| {
            b.extend_from_slice(b"newer");
            Ok(())
        });
        newer.run().unwrap();
        older.run().unwrap();
        assert_eq!(read(&path), b"newer");
    }

    #[test]
    fn a_failed_render_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        let order = WriteOrder::new();
        order
            .job(path.clone(), KEY, AAD, |b| {
                b.extend_from_slice(b"good");
                Ok(())
            })
            .run()
            .unwrap();
        let failing = order.job(path.clone(), KEY, AAD, |_| Err(io::Error::other("no")));
        assert!(failing.run().is_err());
        assert_eq!(read(&path), b"good");
    }

    /// The process dying between the snapshot and the write (the job exists,
    /// never runs) leaves the file as the last completed write made it, and a
    /// half-finished write never shows: the file is replaced atomically.
    #[test]
    fn a_crash_between_the_snapshot_and_the_write_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        let order = WriteOrder::new();
        order
            .job(path.clone(), KEY, AAD, |b| {
                b.extend_from_slice(b"old");
                Ok(())
            })
            .run()
            .unwrap();
        let lost = order.job(path.clone(), KEY, AAD, |b| {
            b.extend_from_slice(b"new");
            Ok(())
        });
        drop(lost);
        assert_eq!(read(&path), b"old");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(leftovers.len(), 1, "no temporary file is left behind: {leftovers:?}");
    }

    struct Slow {
        order: WriteOrder,
        path: PathBuf,
        dirty: bool,
        value: u32,
    }

    impl Flushable for Slow {
        fn begin_flush(&mut self) -> Option<WriteJob> {
            if !self.dirty {
                return None;
            }
            self.dirty = false;
            let v = self.value;
            Some(self.order.job(self.path.clone(), KEY, AAD, move |b| {
                b.extend_from_slice(v.to_string().as_bytes());
                Ok(())
            }))
        }

        fn flush_failed(&mut self) {
            self.dirty = true;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lock_is_free_while_the_file_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let order = WriteOrder::new();
        order.set_delay_ms(400);
        let path = dir.path().join("f.bin");
        let store = Arc::new(tokio::sync::Mutex::new(Slow { order, path: path.clone(), dirty: true, value: 1 }));
        let flushing = {
            let store = store.clone();
            tokio::spawn(async move { flush_off_lock(&store).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = Instant::now();
        {
            let mut s = store.lock().await;
            s.value = 2;
            s.dirty = true;
        }
        assert!(started.elapsed() < Duration::from_millis(100), "the store lock waited for the disk: {:?}", started.elapsed());
        flushing.await.unwrap();
        assert_eq!(read(&path), b"1", "the write carries the state of its snapshot");
        flush_off_lock(&store).await;
        assert_eq!(read(&path), b"2");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_write_is_tried_again_at_the_next_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone").join("f.bin");
        let store = tokio::sync::Mutex::new(Slow { order: WriteOrder::new(), path: path.clone(), dirty: true, value: 5 });
        flush_off_lock(&store).await;
        assert!(store.lock().await.dirty, "the state is not on disk, so it stays due");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        flush_off_lock(&store).await;
        assert_eq!(read(&path), b"5");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn blocking_work_under_a_lock_does_not_starve_other_tasks() {
        let ticks = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ticker = {
            let ticks = ticks.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ticks.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let before = ticks.load(Ordering::SeqCst);
        // As a connection task does: on the runtime's worker, not on the test thread.
        tokio::spawn(async { blocking(|| std::thread::sleep(Duration::from_millis(400))) }).await.unwrap();
        let during = ticks.load(Ordering::SeqCst) - before;
        ticker.abort();
        assert!(during >= 10, "other tasks ran only {during} times while one waited for the disk");
    }
}
