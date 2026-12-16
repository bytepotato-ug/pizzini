//! Peak memory of the relay under full load. A measurement, not a check: it is
//! ignored and prints its numbers. The unit's memory limit is sized from them.
//!
//! The load, all at the limits of the tables:
//!  * the state directory is full: 50,000 records of identities, 50,000 pins,
//!    50,000 push registrations, 100,000 delivery chains, both tables of bundle
//!    request counters at 200,000 keys and an offline pool of 16,384 frames
//!    (64 MiB), built by the ignored test `load_state::write_full_state`;
//!  * about 4,000 bound connections and 1,000 that have not said HELLO yet;
//!  * the outbound budget full: 24 established recipients that never read, each
//!    sent more than its 4 MiB, the rest spilling into the offline pool;
//!  * 16,384 pairs in the table that rate-limits seeds;
//!  * a churn of HELLOs from new identities that fills the table of verify keys
//!    and the replay set;
//!  * then a SEND every second to an offline recipient, so that the offline
//!    pool (full, 64 MiB, written as hex text inside an encrypted file) is
//!    written again every five seconds, which is the moment of peak memory.
//!
//! Recipe (release build; the relay binary of the same profile is started):
//!
//! ```text
//! export FULL_LOAD_DIR=$(mktemp -d)
//! cargo test --release -p pizzini-relay --bin pizzini-relay -- --ignored --nocapture write_full_state
//! ulimit -n 20000
//! cargo test --release -p pizzini-relay --test full_load -- --ignored --nocapture
//! ```
//!
//! The peak is read three ways: sampled from `ps` (and `/proc` on Linux) every
//! 50 ms, and from `/usr/bin/time` (maximum resident set size and, on macOS, the
//! peak memory footprint) for the whole life of the process. `HELLO_CHURN`
//! (default 30,000, at most 100,000) sets the number of HELLOs in the churn
//! (`FULL_LOAD_IDLE_ONLY=1` only starts the relay on the full state and waits);
//! it runs in batches of 7,500 with a pause of 31 seconds between them.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libsignal_protocol::IdentityKeyPair;
use rand::TryRngCore;

const T_HELLO: u8 = 1;
const T_SEND: u8 = 2;
const T_STATUS_REQUEST: u8 = 8;
const T_STATUS_RESPONSE: u8 = 9;
const T_REGISTER_CHAIN: u8 = 12;
const T_CHAIN_SEED_DELIVERY: u8 = 13;

const LARGEST_SEALED: usize = 262_144 + 4_096;
/// HELLOs per batch of the churn (see the use).
const CHURN_BATCH: usize = 7_500;

fn blob(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Identity {
    kp: IdentityKeyPair,
    id: Vec<u8>,
}

impl Identity {
    fn new() -> Identity {
        let mut rng = rand::rngs::OsRng.unwrap_err();
        Identity::from_pair(IdentityKeyPair::generate(&mut rng))
    }

    fn from_pair(kp: IdentityKeyPair) -> Identity {
        let id = kp.identity_key().serialize().to_vec();
        Identity { kp, id }
    }

    fn hello_v3(&self) -> Vec<u8> {
        let vk = [7u8; 33];
        let nonce: [u8; 16] = rand::random();
        let ts = now_secs();
        let mut signed = Vec::new();
        signed.extend_from_slice(&16u16.to_be_bytes());
        signed.extend_from_slice(b"pizzini.hello.v3");
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&vk);
        signed.extend_from_slice(&ts.to_be_bytes());
        signed.extend_from_slice(&nonce);
        let mut rng = rand::rngs::OsRng.unwrap_err();
        let sig = self.kp.private_key().calculate_signature(&signed, &mut rng).unwrap().to_vec();
        let mut f = vec![T_HELLO, 3];
        blob(&mut f, &self.id);
        blob(&mut f, &vk);
        f.extend_from_slice(&ts.to_be_bytes());
        blob(&mut f, &nonce);
        blob(&mut f, &sig);
        f
    }
}

struct Chain {
    id: [u8; 16],
    positions: Vec<[u8; 32]>,
    length: u32,
}

impl Chain {
    fn new(tag: u8, length: u32) -> Chain {
        let mut positions = vec![[tag; 32]];
        for _ in 0..length {
            let last = *positions.last().unwrap();
            positions.push(*blake3::hash(&last).as_bytes());
        }
        Chain { id: [tag; 16], positions, length }
    }

    fn register_frame(&self) -> Vec<u8> {
        let mut f = vec![T_REGISTER_CHAIN];
        f.extend_from_slice(&self.id);
        f.extend_from_slice(&self.positions[self.length as usize]);
        f.extend_from_slice(&self.length.to_be_bytes());
        f
    }

    fn token(&self, i: u32) -> Vec<u8> {
        let mut t = Vec::with_capacity(52);
        t.extend_from_slice(&self.id);
        t.extend_from_slice(&i.to_be_bytes());
        t.extend_from_slice(&self.positions[(self.length - i) as usize]);
        t
    }
}

fn send_v3(to: &[u8], token: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut f = vec![T_SEND];
    blob(&mut f, to);
    f.extend_from_slice(&3600u32.to_be_bytes());
    blob(&mut f, token);
    f.extend_from_slice(sealed);
    f
}

fn seed_v3(to: &[u8], from: &[u8], total_len: usize) -> Vec<u8> {
    let mut f = vec![T_CHAIN_SEED_DELIVERY];
    blob(&mut f, to);
    blob(&mut f, from);
    f.resize(total_len, 0x33);
    f
}

struct Client {
    s: TcpStream,
}

impl Client {
    fn open(port: u16, hello: &[u8]) -> Client {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_nodelay(true).unwrap();
        let mut c = Client { s };
        c.send(hello);
        c
    }

    /// A connection whose receive buffer is as small as the system allows. The
    /// relay writes a frame as soon as the socket takes it, so on a connection
    /// with a large buffer (loopback buffers grow to megabytes) the queue of the
    /// relay would stay empty, which a slow phone on Tor does not do.
    fn open_with_small_buffer(port: u16, hello: &[u8]) -> Client {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let s = rt.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        s.set_nonblocking(false).unwrap();
        s.set_nodelay(true).unwrap();
        let mut c = Client { s };
        c.send(hello);
        c
    }

    fn send(&mut self, payload: &[u8]) {
        let mut buf = (payload.len() as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(payload);
        self.s.write_all(&buf).unwrap();
    }

    fn read_frame(&mut self, ms: u64) -> Option<Vec<u8>> {
        self.s.set_read_timeout(Some(Duration::from_millis(ms))).unwrap();
        let mut len = [0u8; 4];
        self.s.read_exact(&mut len).ok()?;
        self.s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
        self.s.read_exact(&mut buf).ok()?;
        Some(buf)
    }

    fn barrier(&mut self) {
        self.send(&[T_STATUS_REQUEST]);
        loop {
            let f = self.read_frame(120_000).expect("STATUS_RESPONSE");
            if f[0] == T_STATUS_RESPONSE {
                return;
            }
        }
    }
}

fn online(port: u16, who: &Identity) -> Client {
    let mut c = Client::open(port, &who.hello_v3());
    c.barrier();
    c
}

// ---------------------------------------------------------------------
// The relay process and its memory
// ---------------------------------------------------------------------

struct Sampler {
    peak_kib: Arc<AtomicU64>,
    /// The peak since the last report, so that each phase shows its own.
    phase_kib: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn rss_kib(pid: u32) -> u64 {
    if let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
        // VmHWM is the kernel's own peak, VmRSS the present value; the larger
        // of the two is what a sample can learn.
        let field = |name: &str| {
            text.lines()
                .find(|l| l.starts_with(name))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        return field("VmHWM:").max(field("VmRSS:"));
    }
    let out = Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or(0)
}

impl Sampler {
    fn start(pid: u32) -> Sampler {
        let peak_kib = Arc::new(AtomicU64::new(0));
        let phase_kib = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (p, ph, s) = (peak_kib.clone(), phase_kib.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let now = rss_kib(pid);
                p.fetch_max(now, Ordering::SeqCst);
                ph.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Sampler { peak_kib, phase_kib, stop, thread: Some(thread) }
    }

    fn peak_mib(&self) -> u64 {
        self.peak_kib.load(Ordering::SeqCst) / 1024
    }

    /// The peak since the last call, which starts the next phase.
    fn take_phase_peak_mib(&self) -> u64 {
        self.phase_kib.swap(0, Ordering::SeqCst) / 1024
    }

    fn finish(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Relay {
    wrapper: Child,
    pid: u32,
    port: u16,
    time_file: PathBuf,
}

fn child_pid(parent: u32) -> Option<u32> {
    let out = Command::new("pgrep").args(["-P", &parent.to_string()]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).split_whitespace().next()?.parse().ok()
}

impl Relay {
    fn start(state: &Path, scratch: &Path) -> Relay {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let bin = env!("CARGO_BIN_EXE_pizzini-relay");
        let time_file = scratch.join("time.txt");
        let verbose = if cfg!(target_os = "macos") { "-l" } else { "-v" };
        let mut cmd = Command::new("/usr/bin/time");
        cmd.args([verbose, "-o"]).arg(&time_file).arg(bin);
        cmd.env("PIZZINI_RELAY_BIND", format!("127.0.0.1:{port}"))
            .env("PIZZINI_RELAY_HEALTH_BIND", "off")
            .env("PIZZINI_RELAY_STATE_DIR", state)
            .stdout(Stdio::piped())
            .stderr(if std::env::var("FULL_LOAD_STDERR").is_ok() { Stdio::inherit() } else { Stdio::null() });
        if std::env::var("FULL_LOAD_STDERR").is_ok() {
            cmd.env("PIZZINI_RELAY_DIAG", "1");
        }
        let mut wrapper = cmd.spawn().expect("spawn /usr/bin/time and the relay");
        let stdout = wrapper.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut tx = Some(tx);
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if std::env::var("FULL_LOAD_STDERR").is_ok() {
                    eprintln!("RELAY {line}");
                }
                if line.contains(" listening on ") {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(());
                    }
                }
            }
        });
        rx.recv_timeout(Duration::from_secs(300)).expect("the relay did not start listening");
        let pid = child_pid(wrapper.id()).unwrap_or(wrapper.id());
        Relay { wrapper, pid, port, time_file }
    }

    /// Ask the relay to end (SIGTERM, as systemd does) and return what
    /// `/usr/bin/time` wrote about it.
    fn stop(mut self) -> String {
        self.end();
        std::fs::read_to_string(&self.time_file).unwrap_or_default()
    }

    fn end(&mut self) {
        let _ = Command::new("kill").args(["-TERM", &self.pid.to_string()]).status();
        let _ = self.wrapper.wait();
    }
}

impl Drop for Relay {
    /// A measurement that panics must not leave the relay running.
    fn drop(&mut self) {
        if matches!(self.wrapper.try_wait(), Ok(None)) {
            self.end();
        }
    }
}

/// Run `work(i)` for 0..n on `threads` threads and collect the results in order.
fn parallel<T: Send + 'static>(n: usize, threads: usize, work: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let work = Arc::new(work);
    let out: Arc<Mutex<Vec<(usize, T)>>> = Arc::new(Mutex::new(Vec::new()));
    let next = Arc::new(AtomicU64::new(0));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let (work, out, next) = (work.clone(), out.clone(), next.clone());
            std::thread::spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst) as usize;
                if i >= n {
                    break;
                }
                let r = work(i);
                out.lock().unwrap().push((i, r));
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let mut v = Arc::try_unwrap(out).ok().unwrap().into_inner().unwrap();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

fn copy_dir(from: &Path, to: &Path) {
    let status = Command::new("cp").arg("-R").arg(from).arg(to).status().unwrap();
    assert!(status.success());
}

#[test]
#[ignore = "measurement, not a check (see the module comment)"]
fn peak_memory_under_full_load() {
    let root = PathBuf::from(std::env::var("FULL_LOAD_DIR").expect("FULL_LOAD_DIR, see the module comment"));
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("state");
    copy_dir(&root.join("state"), &state);
    let state_bytes: u64 = std::fs::read_dir(&state).unwrap().filter_map(|e| e.ok()?.metadata().ok()).map(|m| m.len()).sum();
    println!("state directory: {} MiB", state_bytes / (1024 * 1024));

    let identities: Vec<Arc<Identity>> = std::fs::read_to_string(root.join("identities.hex"))
        .unwrap()
        .lines()
        .map(|l| {
            let bytes: Vec<u8> = (0..l.len() / 2).map(|i| u8::from_str_radix(&l[2 * i..2 * i + 2], 16).unwrap()).collect();
            Arc::new(Identity::from_pair(IdentityKeyPair::try_from(bytes.as_slice()).unwrap()))
        })
        .collect();
    assert!(identities.len() >= 1100);

    let relay = Relay::start(&state, scratch.path());
    let port = relay.port;
    let mut sampler = Sampler::start(relay.pid);
    let t0 = Instant::now();
    let report = |sampler: &Sampler, phase: &str| {
        println!(
            "[{:>5.1}s] {:<46} rss now {:>4} MiB, peak in the phase {:>4} MiB, peak so far {:>4} MiB",
            t0.elapsed().as_secs_f64(),
            phase,
            rss_kib(relay.pid) / 1024,
            sampler.take_phase_peak_mib(),
            sampler.peak_mib()
        );
    };
    std::thread::sleep(Duration::from_secs(8));
    report(&sampler, "started on the full state, idle");
    if std::env::var("FULL_LOAD_IDLE_ONLY").is_ok() {
        // Only the start on the full state, to tell what loading it costs from
        // what the load adds.
        for _ in 0..4 {
            std::thread::sleep(Duration::from_secs(10));
            report(&sampler, "idle");
        }
        sampler.finish();
        println!("--- /usr/bin/time ---\n{}", relay.stop());
        return;
    }

    // Bound connections: 1,000 established ones from the book, 3,000 new ones.
    let ids = Arc::new(identities.clone());
    let mut held: Vec<Client> = parallel(1000, 8, {
        let ids = ids.clone();
        move |i| online(port, &ids[100 + i])
    });
    held.extend(parallel(3000, 8, move |_| online(port, &Identity::new())));
    report(&sampler, "4,000 bound connections, idle");

    // The table that rate-limits seeds: 64 connections with 256 made-up
    // recipients each is 16,384 pairs.
    let seeders = parallel(64, 8, move |a| {
        let who = Identity::new();
        let mut c = online(port, &who);
        for i in 0..256u32 {
            let mut to = [0x70 + a as u8; 33];
            to[1..5].copy_from_slice(&i.to_be_bytes());
            c.send(&seed_v3(&to, &who.id, 100));
        }
        c.barrier();
        c
    });
    held.extend(seeders);
    report(&sampler, "16,384 seed pairs");

    // Churn of HELLOs from new identities: verify keys and replay set. A
    // closed connection keeps its port in TIME_WAIT on the side that closed it,
    // and a host has about 16,000 ports for that, so the churn goes in batches
    // with a pause after each, in which the ports are released.
    let churn: usize = std::env::var("HELLO_CHURN").ok().and_then(|v| v.parse().ok()).unwrap_or(30_000).min(100_000);
    let mut done = 0;
    while done < churn {
        let batch = (churn - done).min(CHURN_BATCH);
        parallel(batch, 8, move |_| {
            let mut c = online(port, &Identity::new());
            c.send(&[T_STATUS_REQUEST]);
        });
        done += batch;
        report(&sampler, &format!("{done} HELLOs from new identities"));
        if done < churn {
            std::thread::sleep(Duration::from_secs(31));
        }
    }

    // From here the clock runs: a connection that does not read is ended after
    // its backlog stayed over half of the limit for a minute.
    // 1,000 connections that have not said HELLO (they are closed after 30 s).
    let raw: Vec<TcpStream> = (0..1000).filter_map(|_| TcpStream::connect(("127.0.0.1", port)).ok()).collect();

    // The outbound budget: 24 established recipients that never read.
    let recipients: Vec<(Arc<Identity>, Arc<Chain>)> =
        (0..24).map(|i| (identities[i].clone(), Arc::new(Chain::new(0x40 + i as u8, 300)))).collect();
    let mut stuck: Vec<Client> = Vec::new();
    for (who, chain) in &recipients {
        let mut c = Client::open_with_small_buffer(port, &who.hello_v3());
        c.barrier();
        c.send(&chain.register_frame());
        c.barrier();
        stuck.push(c);
    }
    // One offline recipient that the periodic SENDs go to.
    let offline = (identities[40].clone(), Arc::new(Chain::new(0x7e, 300)));
    {
        let mut c = online(port, &offline.0);
        c.send(&offline.1.register_frame());
        c.barrier();
    }
    let recipients = Arc::new(recipients);
    let sender_ids = Arc::new(identities[24..32].to_vec());
    // Each of eight senders sends three recipients 40 frames of the largest size.
    let rec = recipients.clone();
    let sent = parallel(8, 8, move |s| {
        let who = &sender_ids[s];
        let mut c = online(port, who);
        let mut sealed = vec![0x5au8; LARGEST_SEALED];
        let mut n = 0u32;
        for r in 0..3 {
            let (target, chain) = &rec[s * 3 + r];
            for k in 1..=40u32 {
                sealed[..4].copy_from_slice(&k.to_be_bytes());
                sealed[4] = (s * 3 + r) as u8;
                c.send(&send_v3(&target.id, &chain.token(k), &sealed));
                n += 1;
            }
        }
        c.barrier();
        n
    });
    println!("outbound load: {} frames of {} bytes sent to 24 recipients that do not read", sent.iter().sum::<u32>(), LARGEST_SEALED);
    report(&sampler, "outbound budget full, offline pool churning");

    // Keep the offline pool changing so that it is written every five seconds.
    let mut sender = online(port, &identities[33]);
    let mut at = 0u32;
    let until = Instant::now() + Duration::from_secs(40);
    let mut next_report = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        at += 1;
        let sealed = vec![at as u8; 4000];
        sender.send(&send_v3(&offline.0.id, &offline.1.token(at), &sealed));
        sender.barrier();
        std::thread::sleep(Duration::from_secs(1));
        if Instant::now() >= next_report {
            report(&sampler, "writing the full pool every five seconds");
            next_report += Duration::from_secs(10);
        }
    }
    drop(raw);
    report(&sampler, "end of the load");

    // What did the relay hold for the 24 recipients that never read? Reading it
    // now (the budget is free again afterwards) shows how full the outbound
    // budget was: the queues of the connections plus what the sockets took.
    let per_recipient: Vec<(u64, bool)> = parallel(stuck.len(), 8, {
        let stuck: Vec<Arc<Mutex<Client>>> = stuck.drain(..).map(|c| Arc::new(Mutex::new(c))).collect();
        move |i| {
            let mut c = stuck[i].lock().unwrap();
            let mut bytes = 0u64;
            while let Some(f) = c.read_frame(1_500) {
                bytes += f.len() as u64 + 4;
            }
            // Was the connection ended by the relay in the meantime?
            c.s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let mut probe = [0u8; 1];
            let closed = matches!(c.s.read(&mut probe), Ok(0));
            (bytes, closed)
        }
    });
    let drained: u64 = per_recipient.iter().map(|(b, _)| b).sum();
    println!(
        "per recipient (MiB, ended by the relay): {:?}",
        per_recipient.iter().map(|(b, c)| (b / (1024 * 1024), *c)).collect::<Vec<_>>()
    );
    println!("delivered to the 24 recipients that did not read, once they read: {} MiB", drained / (1024 * 1024));
    sampler.finish();
    let sampled = sampler.peak_mib();
    drop(held);
    let time = relay.stop();
    println!("--- /usr/bin/time ---\n{time}");
    println!("SAMPLED PEAK {sampled} MiB (ps every 50 ms)");
}
