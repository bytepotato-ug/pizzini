//! In-process Tor client (Arti) for the iOS app, behind the cargo feature
//! `arti`.
//!
//! Shape:
//!
//! ```text
//!   Swift RelayClient ──SOCKS5──► Unix socket (0600, app container)
//!                                    │  tor::socks (CONNECT, onion only)
//!                                    ▼
//!                              arti TorClient::connect
//! ```
//!
//! There is no TCP listener anywhere. Everything runs on one dedicated
//! multi-thread tokio runtime owned by a background thread; the C ABI in
//! `tor_ffi.rs` only starts it, reads a status snapshot, retires circuits
//! and stops it.
//!
//! Fail closed: the only upstream is `TorClient::connect` with onion
//! services enabled and the SOCKS layer refuses everything that is not a
//! v3 onion address. If Arti cannot bootstrap, nothing is dialed.

pub mod socks;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use arti_client::config::{BoolOrAuto, TorClientConfigBuilder};
use arti_client::{
    BootstrapBehavior, ErrorKind, HasKind, StreamPrefs, TorClient,
};
use futures_util::StreamExt;
use tokio::net::UnixListener;
use tokio::sync::watch;
use tor_rtcompat::PreferredRuntime;

use socks::{Reply, Target, Upstream};

/// Longest time one onion CONNECT may take (descriptor fetch, intro and
/// rendezvous circuits, retries). Longer than the app's own dial budget,
/// so the app, not this layer, decides when to give up.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);
/// Memory ceiling handed to Arti's memory quota (see `run`).
const MEMORY_QUOTA_BYTES: usize = 256 * 1024 * 1024;
/// `sockaddr_un.sun_path` is 104 bytes on Darwin (108 on Linux), NUL
/// included.
pub(crate) const MAX_SOCKET_PATH_BYTES: usize = 103;

/// What `pizzini_tor_status` reports.
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    /// 0 to 100. 100 exactly when `ready`.
    pub percent: u8,
    /// Arti can carry traffic.
    pub ready: bool,
    /// Arti reports it is stuck (offline, filtered, clock skew, failed).
    pub blocked: bool,
    /// Phase tag from the same vocabulary the C tor controller used
    /// (`starting`, `conn`, `loading_status`, `done`), or `blocked` /
    /// `failed`. The Swift side maps it to a user-facing label.
    pub label: &'static str,
}

impl Status {
    const fn idle() -> Self {
        Status { percent: 0, ready: false, blocked: false, label: "starting" }
    }
}

/// Maps arti's bootstrap fraction and flags to the 0..100 scale and tag
/// the app already understands. Pure, tested.
pub fn map_status(frac: f32, ready: bool, blocked: bool) -> Status {
    if ready {
        return Status { percent: 100, ready: true, blocked: false, label: "done" };
    }
    let pct = (frac.clamp(0.0, 1.0) * 100.0).floor() as u8;
    // Never claim 100 before the ready flag says so.
    let percent = pct.min(99);
    let label = if blocked {
        "blocked"
    } else if percent == 0 {
        "starting"
    } else if percent < 15 {
        // The first 15 percent are the connection to the first relay.
        "conn"
    } else {
        "loading_status"
    };
    Status { percent, ready: false, blocked, label }
}

struct Shared {
    status: Mutex<Status>,
    /// Client new streams use. Replaced by an isolated clone to retire
    /// circuits; the base client stays alive in the runtime thread.
    current: RwLock<Option<Arc<TorClient<PreferredRuntime>>>>,
    base: RwLock<Option<Arc<TorClient<PreferredRuntime>>>>,
    /// Handle of the runtime Arti runs on. In-process callers
    /// (`connect_onion`) start their connect on it, because Arti's timers
    /// and tasks need that runtime to be the current one.
    runtime: RwLock<Option<tokio::runtime::Handle>>,
}

struct Running {
    shutdown: watch::Sender<bool>,
    thread: JoinHandle<()>,
    shared: Arc<Shared>,
    socket_path: PathBuf,
}

static STATE: Mutex<Option<Running>> = Mutex::new(None);

struct ArtiUpstream {
    shared: Arc<Shared>,
}

fn reply_for(kind: ErrorKind) -> Reply {
    match kind {
        ErrorKind::OnionServiceNotFound
        | ErrorKind::OnionServiceNotRunning
        | ErrorKind::OnionServiceAddressInvalid
        | ErrorKind::RemoteHostNotFound => Reply::HostUnreachable,
        ErrorKind::RemoteConnectionRefused => Reply::ConnectionRefused,
        ErrorKind::TorNetworkTimeout | ErrorKind::ExitTimeout => Reply::TtlExpired,
        ErrorKind::TorAccessFailed | ErrorKind::BootstrapRequired => Reply::NetworkUnreachable,
        _ => Reply::GeneralFailure,
    }
}

impl Upstream for ArtiUpstream {
    type Stream = arti_client::DataStream;

    fn connect(
        &self,
        target: &Target,
    ) -> impl std::future::Future<Output = Result<Self::Stream, Reply>> + Send {
        let client = self.shared.current.read().ok().and_then(|g| g.clone());
        let host = target.host.clone();
        let port = target.port;
        async move {
            let Some(client) = client else {
                return Err(Reply::NetworkUnreachable);
            };
            let mut prefs = StreamPrefs::new();
            prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
            match tokio::time::timeout(
                CONNECT_TIMEOUT,
                client.connect_with_prefs((host.as_str(), port), &prefs),
            )
            .await
            {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(reply_for(e.kind())),
                Err(_) => Err(Reply::TtlExpired),
            }
        }
    }
}

/// The directory of the socket must be a real directory of this user that nobody else can enter. With that in place
/// nobody else can reach or swap the socket, also not between `bind` and the `chmod` that follows it.
fn require_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let md = std::fs::symlink_metadata(dir)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !md.is_dir() || md.uid() != me || md.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socket directory is not private to this user"));
    }
    Ok(())
}

/// Removes a stale socket file left by a previous process, but only if
/// it really is a socket (never a regular file someone put there).
fn remove_stale_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => std::fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket path exists and is not a socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path too long"));
    }
    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
        require_private_dir(parent)?;
    }
    remove_stale_socket(path)?;
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Why `start` failed, as the C ABI needs to tell them apart.
#[derive(Debug, PartialEq, Eq)]
pub enum StartError {
    InvalidArg,
    Internal,
}

/// Starts Arti (idempotent: a second call while running returns Ok and
/// changes nothing). Blocks only until the runtime has created the client
/// and bound the socket, not until bootstrap finished.
pub fn start(state_dir: &Path, cache_dir: &Path, socket_path: &Path) -> Result<(), StartError> {
    let mut guard = STATE.lock().map_err(|_| StartError::Internal)?;
    if guard.is_some() {
        return Ok(());
    }
    if socket_path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return Err(StartError::InvalidArg);
    }

    let shared = Arc::new(Shared {
        status: Mutex::new(Status::idle()),
        current: RwLock::new(None),
        base: RwLock::new(None),
        runtime: RwLock::new(None),
    });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), StartError>>();

    let (state, cache, sock) = (state_dir.to_owned(), cache_dir.to_owned(), socket_path.to_owned());
    let thread_shared = shared.clone();
    let thread = std::thread::Builder::new()
        .name("pizzini-arti".into())
        .spawn(move || run(state, cache, sock, thread_shared, shutdown_rx, ready_tx))
        .map_err(|_| StartError::Internal)?;

    match ready_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(())) => {
            *guard = Some(Running {
                shutdown: shutdown_tx,
                thread,
                shared,
                socket_path: socket_path.to_owned(),
            });
            Ok(())
        }
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            // The thread did not report in time. Ask it to stop and let
            // it finish on its own; do not block the caller further.
            let _ = shutdown_tx.send(true);
            Err(StartError::Internal)
        }
    }
}

fn run(
    state_dir: PathBuf,
    cache_dir: PathBuf,
    socket_path: PathBuf,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
    ready: std::sync::mpsc::Sender<Result<(), StartError>>,
) {
    // Arti's rustls use needs a process-wide provider. `ring` only; an
    // Err means one is already installed (a second start), which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("pizzini-arti-rt")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => {
            let _ = ready.send(Err(StartError::Internal));
            return;
        }
    };

    rt.block_on(async {
        let setup = async {
            let runtime = PreferredRuntime::current().map_err(|_| StartError::Internal)?;
            let mut builder = TorClientConfigBuilder::from_directories(&state_dir, &cache_dir);
            // Arti's default quota is derived from the physical memory
            // (about three quarters of it), far above what iOS lets an
            // app keep. A fixed ceiling makes Arti reclaim its queues
            // well before the system would terminate the app. Approximate,
            // not a hard limit; not yet measured on a device.
            builder.system().memory().max(MEMORY_QUOTA_BYTES);
            let config = builder.build().map_err(|_| StartError::InvalidArg)?;
            let client = TorClient::with_runtime(runtime)
                .config(config)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped()
                .map_err(|_| StartError::Internal)?;
            let listener = bind_socket(&socket_path).map_err(|_| StartError::Internal)?;
            Ok::<_, StartError>((client, listener))
        }
        .await;

        let (client, listener) = match setup {
            Ok(v) => v,
            Err(e) => {
                let _ = ready.send(Err(e));
                return;
            }
        };

        *shared.runtime.write().expect("tor runtime lock") = Some(tokio::runtime::Handle::current());
        *shared.base.write().expect("tor base lock") = Some(client.clone());
        *shared.current.write().expect("tor current lock") = Some(client.clone());

        // Status: map arti's bootstrap events to the app's 0..100 scale.
        let mut events = client.bootstrap_events();
        let status_shared = shared.clone();
        let status_task = tokio::spawn(async move {
            while let Some(ev) = events.next().await {
                let s = map_status(ev.as_frac(), ev.ready_for_traffic(), ev.blocked().is_some());
                if let Ok(mut g) = status_shared.status.lock() {
                    // Do not let a late event un-ready a finished bootstrap
                    // label flicker; readiness is re-derived each time.
                    *g = s;
                }
            }
        });

        // Bootstrap. A fatal error is surfaced as blocked/failed so the
        // app's stall logic can give up; it never falls back to clearnet.
        let boot_client = client.clone();
        let boot_shared = shared.clone();
        let boot_task = tokio::spawn(async move {
            if boot_client.bootstrap().await.is_err() {
                if let Ok(mut g) = boot_shared.status.lock() {
                    if !g.ready {
                        g.blocked = true;
                        g.label = "failed";
                    }
                }
            }
        });

        let serve_task = tokio::spawn(socks::serve(
            listener,
            Arc::new(ArtiUpstream { shared: shared.clone() }),
        ));

        let _ = ready.send(Ok(()));

        // Wait for the stop request (or for the sender to disappear).
        while !*shutdown.borrow() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }

        serve_task.abort();
        boot_task.abort();
        status_task.abort();
        let _ = serve_task.await;
        *shared.current.write().expect("tor current lock") = None;
        *shared.base.write().expect("tor base lock") = None;
        *shared.runtime.write().expect("tor runtime lock") = None;
        drop(client);
    });

    // Dropping the runtime cancels every per-connection task, which
    // releases the last TorClient clones and with them the state lock.
    rt.shutdown_timeout(Duration::from_secs(5));
    let _ = std::fs::remove_file(&socket_path);
}

/// Open an Arti stream to a v3 onion service, for in-process callers (the
/// shared client core) that need no SOCKS5 hop. Same rules as the SOCKS
/// server: onion only (anything else is `InvalidInput`), onion connections
/// enabled, the current isolation group (`retire_circuits`), the same
/// `CONNECT_TIMEOUT`. `NotConnected` when Arti is not running (call `start`
/// first; bootstrap may still be in progress, the connect then waits for it).
pub async fn connect_onion(host: &str, port: u16) -> io::Result<arti_client::DataStream> {
    if !socks::is_v3_onion(host) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a v3 onion address"));
    }
    let (upstream, handle) = {
        let guard = STATE.lock().map_err(|_| io::Error::other("tor state lock"))?;
        let Some(running) = guard.as_ref() else {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "tor is not running"));
        };
        let handle = running.shared.runtime.read().ok().and_then(|g| g.clone());
        let Some(handle) = handle else {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "tor runtime is not up"));
        };
        (ArtiUpstream { shared: running.shared.clone() }, handle)
    };
    let target = Target { host: host.to_ascii_lowercase(), port };
    let joined = handle.spawn(async move { upstream.connect(&target).await }).await;
    match joined {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(reply)) => Err(io::Error::new(
            match reply {
                Reply::ConnectionRefused => io::ErrorKind::ConnectionRefused,
                Reply::TtlExpired => io::ErrorKind::TimedOut,
                Reply::NetworkUnreachable | Reply::HostUnreachable => io::ErrorKind::NotConnected,
                _ => io::ErrorKind::Other,
            },
            format!("onion connect failed: {reply:?}"),
        )),
        Err(_) => Err(io::Error::other("tor runtime stopped")),
    }
}

/// Current status snapshot (all zero and "starting" when not running).
pub fn status() -> Status {
    let guard = match STATE.lock() {
        Ok(g) => g,
        Err(_) => return Status::idle(),
    };
    match guard.as_ref() {
        Some(r) => r.shared.status.lock().map(|s| s.clone()).unwrap_or_else(|_| Status::idle()),
        None => Status::idle(),
    }
}

/// Retires the circuits new streams would share by switching to a fresh
/// isolation group. Existing streams are not touched; the caller drops
/// and redials its own connections (as it does on a network change).
pub fn retire_circuits() -> Result<(), StartError> {
    let guard = STATE.lock().map_err(|_| StartError::Internal)?;
    let Some(running) = guard.as_ref() else {
        return Err(StartError::InvalidArg);
    };
    let base = running.shared.base.read().map_err(|_| StartError::Internal)?;
    let Some(base) = base.as_ref() else {
        return Err(StartError::Internal);
    };
    let fresh = base.isolated_client();
    *running.shared.current.write().map_err(|_| StartError::Internal)? = Some(fresh);
    Ok(())
}

/// Stops Arti and waits until its runtime is gone and the socket file is
/// removed. Idempotent.
pub fn stop() {
    let running = match STATE.lock() {
        Ok(mut g) => g.take(),
        Err(_) => return,
    };
    if let Some(r) = running {
        let _ = r.shutdown.send(true);
        let _ = r.thread.join();
        let _ = std::fs::remove_file(&r.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        // Short: a Unix socket path has about 100 bytes.
        let dir = PathBuf::from(format!("/tmp/pz-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn the_socket_is_bound_in_a_private_directory() {
        let dir = scratch("ok");
        let sock = dir.join("s");
        let listener = bind_socket(&sock).unwrap();
        assert_eq!((mode_of(&dir), mode_of(&sock)), (0o700, 0o600));
        drop(listener);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_directory_others_can_enter_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o755, 0o710, 0o701] {
            let dir = scratch("open");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(bind_socket(&dir.join("s")).unwrap_err().kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(!dir.join("s").exists());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn a_directory_of_another_user_or_behind_a_link_is_refused() {
        // `/usr` belongs to root; the tests do not run as root.
        assert!(require_private_dir(Path::new("/usr")).is_err());
        let (dir, link) = (scratch("real"), scratch("link"));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(require_private_dir(&link).is_err());
        assert!(require_private_dir(&dir).is_ok());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn status_mapping() {
        let s = map_status(0.0, false, false);
        assert_eq!((s.percent, s.ready, s.label), (0, false, "starting"));
        let s = map_status(0.07, false, false);
        assert_eq!((s.percent, s.label), (7, "conn"));
        let s = map_status(0.5, false, false);
        assert_eq!((s.percent, s.label), (50, "loading_status"));
        // Never 100 until ready.
        let s = map_status(1.0, false, false);
        assert_eq!((s.percent, s.ready), (99, false));
        let s = map_status(0.4, true, false);
        assert_eq!((s.percent, s.ready, s.label), (100, true, "done"));
        let s = map_status(0.2, false, true);
        assert!(s.blocked && s.label == "blocked");
        // Out-of-range input is clamped.
        assert_eq!(map_status(-1.0, false, false).percent, 0);
        assert_eq!(map_status(9.0, false, false).percent, 99);
        assert_eq!(map_status(f32::NAN, false, false).percent, 0);
    }

    #[test]
    fn error_kinds_map_to_socks_replies() {
        assert_eq!(reply_for(ErrorKind::OnionServiceNotFound), Reply::HostUnreachable);
        assert_eq!(reply_for(ErrorKind::RemoteConnectionRefused), Reply::ConnectionRefused);
        assert_eq!(reply_for(ErrorKind::TorNetworkTimeout), Reply::TtlExpired);
        assert_eq!(reply_for(ErrorKind::Internal), Reply::GeneralFailure);
    }

    #[test]
    fn socket_path_limit_is_enforced() {
        let long = Path::new("/").join("a".repeat(MAX_SOCKET_PATH_BYTES));
        assert_eq!(
            start(Path::new("/nonexistent/s"), Path::new("/nonexistent/c"), &long),
            Err(StartError::InvalidArg)
        );
        // stop() with nothing running is a no-op.
        stop();
    }

    #[test]
    fn stale_socket_removal_only_touches_sockets() {
        let dir = std::env::temp_dir().join(format!("pz-tor-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("regular");
        std::fs::write(&file, b"x").unwrap();
        assert!(remove_stale_socket(&file).is_err());
        assert!(file.exists());
        assert!(remove_stale_socket(&dir.join("absent")).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
