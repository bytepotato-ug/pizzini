//! Both state machines of a transfer (`TransferSendFlow` and `TransferReceiveFlow` of `TransferFlows.swift`, PROTOCOL 21.3).
//!
//! The platform stays behind two small traits: [`OldPhonePlatform`] (connect to the new phone's service, go offline, read the
//! database, persist the "in doubt" flag, wipe) and [`NewPhonePlatform`] (listen on the service, import, persist the flag, go
//! online, erase). Every phase is reported through `phase_changed`; the countdown of the old phone and its erase are events for
//! the platform: the flow moves through `Grace { seconds_left }` and calls `wipe` at the end.
//!
//! The rules (PROTOCOL 21.3), each with its test in `tests/backup_transfer.rs`:
//!
//! 1. The old phone goes fully offline BEFORE the snapshot is read (`go_offline` is called after both users confirmed the number
//!    and before `plan_snapshot`). If the transfer fails before END was sent, or the new phone answers REJECTED or ABORT, the old
//!    phone comes back online (`resume_after_failed_transfer`).
//! 2. The new phone stays off the relays from the start (`hold_relays`) and goes online (`go_online`) only after CONFIRMED was
//!    sent.
//! 3. The old phone counts down and then wipes only after a CONFIRMED whose hash equals its own.
//! 4. Outcome unknown: from right before END (`mark_in_doubt`) every failure that is not an explicit REJECTED or ABORT keeps the
//!    old phone OFFLINE and offers the user the choices ([`OldPhase::MayHaveCompleted`]).
//! 5. Late confirmation: for 10 minutes the new phone listens again with the same key and code; the old phone asks over a fresh
//!    handshake with the hash of the snapshot it sent.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use zeroize::Zeroize;

use super::channel::SecureChannel;
use super::qr::TransferQrPayload;
use super::session::{self, ReceiveHooks, SendHooks};
use super::{BoxFut, Transport};
use crate::backup::error::{SnapshotError, TransferError};
use crate::backup::snapshot::{AttachmentSource, SnapshotKind, SnapshotPlan, SnapshotSummary};
use crate::backup::spool::{ChunkSource, EncryptedChunkSpool};

/// Why a transfer ended without success, in terms a screen can explain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferFailure {
    /// Old phone: the new phone's service was not found in time.
    NotFound,
    Cancelled,
    NumbersDiffer,
    ConnectionLost,
    /// Old phone: the new phone could not import; nothing was erased.
    RejectedByNewPhone,
    /// New phone: it already has data.
    NotEmpty,
    NewerThanApp,
    NotOnLocalNetwork,
    NotEnoughSpace,
    TooManyAttempts,
    Other,
}

impl TransferFailure {
    /// `TransferFailure.from(_:)` of Swift.
    pub fn from_error(e: &TransferError) -> TransferFailure {
        match e {
            TransferError::Cancelled => TransferFailure::Cancelled,
            TransferError::TimedOut => TransferFailure::NotFound,
            TransferError::ConnectionClosed => TransferFailure::ConnectionLost,
            TransferError::PeerRejected(_) => TransferFailure::RejectedByNewPhone,
            TransferError::NotOnLocalNetwork => TransferFailure::NotOnLocalNetwork,
            TransferError::NotEnoughSpace => TransferFailure::NotEnoughSpace,
            TransferError::TooManyAttempts => TransferFailure::TooManyAttempts,
            TransferError::Snapshot(s) => match s {
                SnapshotError::NotEmptyInstall => TransferFailure::NotEmpty,
                SnapshotError::NewerThanApp { .. } => TransferFailure::NewerThanApp,
                SnapshotError::NotEnoughSpace => TransferFailure::NotEnoughSpace,
                _ => TransferFailure::Other,
            },
            _ => TransferFailure::Other,
        }
    }
}

/// The waits of a transfer. [`Default`] is what the app uses; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct TransferTiming {
    /// New phone: the handshake of one connection.
    pub handshake_timeout_new: Duration,
    /// Old phone: the handshake after connecting.
    pub handshake_timeout_old: Duration,
    /// Old phone: finding and connecting to the new phone's service.
    pub connect_timeout: Duration,
    /// Old phone: the countdown after CONFIRMED.
    pub grace_seconds: u32,
    pub grace_tick: Duration,
    /// Old phone: the late confirmation checks.
    pub late_check_interval: Duration,
    pub late_check_window: Duration,
    /// Old phone: one late question (connect and handshake each).
    pub late_ask_timeout: Duration,
    /// New phone: how long it listens again after a commit it could not confirm.
    pub late_window_new: Duration,
    /// New phone: how long one QR code (service name, key and code) stays valid while the phone waits. Then fresh material is made.
    pub qr_lifetime: Duration,
    /// New phone: how long a connection may stay silent before its first bytes arrive.
    pub first_byte_timeout: Duration,
    /// New phone: handshakes that may run at the same time.
    pub max_handshakes: usize,
    /// New phone: failed handshakes of one source after which its further connections are closed at once.
    pub source_failure_limit: usize,
    /// New phone: failed handshakes of all sources after which the transfer ends with `TooManyAttempts`.
    pub total_failure_limit: usize,
}

impl Default for TransferTiming {
    fn default() -> Self {
        Self {
            handshake_timeout_new: Duration::from_secs(10),
            handshake_timeout_old: Duration::from_secs(20),
            connect_timeout: Duration::from_secs(20),
            grace_seconds: 10,
            grace_tick: Duration::from_secs(1),
            late_check_interval: Duration::from_secs(20),
            late_check_window: Duration::from_secs(10 * 60),
            late_ask_timeout: Duration::from_secs(15),
            late_window_new: Duration::from_secs(10 * 60),
            qr_lifetime: Duration::from_secs(300),
            first_byte_timeout: Duration::from_secs(3),
            max_handshakes: 3,
            source_failure_limit: FailedAttemptCounter::DEFAULT_SOURCE_LIMIT,
            total_failure_limit: FailedAttemptCounter::DEFAULT_LIMIT,
        }
    }
}

/// How often the old phone tries to connect and shake hands before it gives up.
const OLD_ATTEMPTS: usize = 3;
/// The pause between two attempts of the old phone.
const OLD_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// Counts failed connection attempts on the new phone's listener. A failed handshake drops only that connection. A source (see
/// [`super::source`]) that failed `source_limit` times is shut out for the rest of the transfer; after `limit` failures of all
/// sources together the listener stops and the user is told someone may be interfering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedAttemptCounter {
    limit: usize,
    source_limit: usize,
    failures: usize,
    per_source: HashMap<String, usize>,
}

impl FailedAttemptCounter {
    pub const DEFAULT_LIMIT: usize = 30;
    pub const DEFAULT_SOURCE_LIMIT: usize = 3;
    pub fn new(limit: usize) -> Self {
        Self::with_limits(limit, Self::DEFAULT_SOURCE_LIMIT)
    }
    pub fn with_limits(limit: usize, source_limit: usize) -> Self {
        Self { limit, source_limit, failures: 0, per_source: HashMap::new() }
    }
    /// Record a failure of `source` (`None`: the platform cannot tell, it counts only toward the total); true when the total
    /// limit is reached and the listener must stop.
    pub fn record_failure(&mut self, source: Option<&str>) -> bool {
        self.failures += 1;
        if let Some(source) = source {
            *self.per_source.entry(source.to_string()).or_insert(0) += 1;
        }
        self.failures >= self.limit
    }
    /// True when `source` used up its failures: its connections are closed without a handshake.
    pub fn is_blocked(&self, source: Option<&str>) -> bool {
        source.is_some_and(|s| self.per_source.get(s).is_some_and(|n| *n >= self.source_limit))
    }
}

impl Default for FailedAttemptCounter {
    fn default() -> Self {
        Self::new(Self::DEFAULT_LIMIT)
    }
}

/// A one shot user decision that can be made before or after someone waits for it.
struct Decision {
    tx: watch::Sender<Option<bool>>,
    rx: watch::Receiver<Option<bool>>,
}

impl Decision {
    fn new() -> Arc<Decision> {
        let (tx, rx) = watch::channel(None);
        Arc::new(Decision { tx, rx })
    }
    fn decide(&self, v: bool) {
        self.tx.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(v);
                true
            } else {
                false
            }
        });
    }
    async fn wait(&self) -> bool {
        let mut rx = self.rx.clone();
        let decided = rx.wait_for(|v| v.is_some()).await.map(|v| v.unwrap_or(false));
        decided.unwrap_or(false)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------------------------------------------------
// Old phone
// ---------------------------------------------------------------------------------------------------------------------

/// Where the old phone is.
#[derive(Debug, Clone, PartialEq)]
pub enum OldPhase {
    Idle,
    Connecting,
    Checking { number: String },
    Sending { progress: f64 },
    WaitingForNewPhone,
    /// CONFIRMED arrived; this phone erases itself when the countdown ends.
    Grace { seconds_left: u32 },
    Erasing,
    Finished,
    /// Everything was sent but the new phone's answer never arrived. The new phone may hold the identity now; this phone
    /// stays offline.
    MayHaveCompleted { checking: bool },
    /// The user stopped the erase after the new phone had everything.
    HandedOver,
    Failed(TransferFailure),
}

/// What the old phone's platform provides.
pub trait OldPhonePlatform: Send + Sync + 'static {
    /// Find the new phone's service by name and connect (Bonjour or NSD, local network only).
    fn connect<'a>(&'a self, service_name: &'a str, timeout: Duration) -> BoxFut<'a, Result<Arc<dyn Transport>, TransferError>>;
    /// Fully offline: relays torn down, every reconnect path blocked, the session parked so nothing can encrypt
    /// (`holdRelays(.transferOut)`). Called after both users confirmed the number and BEFORE `plan_snapshot`.
    fn go_offline(&self);
    /// Read the database and stat the attachments. Called after `go_offline`.
    fn plan_snapshot(&self) -> Result<(SnapshotPlan, Arc<dyn AttachmentSource>), SnapshotError>;
    /// Right before END: persist that this phone no longer knows who holds the identity (a flag that survives a relaunch) and
    /// the material for a late question (the QR payload and `hash`, kept only in the Keychain or Keystore, 10 minutes).
    fn mark_in_doubt(&self, payload: &TransferQrPayload, hash: &[u8; 32]);
    /// The transfer demonstrably did not happen: come back online.
    fn resume_after_failed_transfer(&self);
    /// The cryptographic erasure of the duress wipe.
    fn wipe(&self);
    /// "Stop" was chosen after the handover and the user keeps the phone with a new identity.
    fn reset_identity_and_keep_phone(&self);
    fn phase_changed(&self, _phase: &OldPhase) {}
}

struct OldState {
    phase: OldPhase,
    payload: Option<TransferQrPayload>,
    sent_hash: Option<[u8; 32]>,
    frozen: bool,
    channel: Option<Arc<SecureChannel>>,
    transport: Option<Arc<dyn Transport>>,
    grace_gen: u64,
    late_gen: u64,
    /// The user cancelled: whatever the run task reports afterwards is not shown (the phase stays `Idle`).
    cancelled: bool,
    /// The user said the check numbers differ. Set before the decision wakes the run task, so the abort that follows can never be
    /// shown instead: a possible man in the middle must not turn into a generic "cancelled".
    numbers_rejected: bool,
}

struct OldInner {
    platform: Arc<dyn OldPhonePlatform>,
    timing: TransferTiming,
    state: Mutex<OldState>,
    decision: Mutex<Arc<Decision>>,
}

/// The old phone's side. It erases itself only after the new phone confirmed the complete, verified snapshot, and after a short
/// grace period.
#[derive(Clone)]
pub struct OldPhoneFlow {
    inner: Arc<OldInner>,
}

struct OldSendHooks {
    flow: OldPhoneFlow,
    payload: TransferQrPayload,
    decision: Arc<Decision>,
}

impl SendHooks for OldSendHooks {
    fn user_confirmed(&mut self) -> BoxFut<'_, Result<(), TransferError>> {
        // The user's decision was awaited before the snapshot was planned; nothing more to wait for.
        let _ = &self.decision;
        Box::pin(async { Ok(()) })
    }

    fn before_end(&mut self, hash: [u8; 32]) -> BoxFut<'_, Result<(), TransferError>> {
        Box::pin(async move {
            // The last point before the new phone can commit: remember durably that this phone no longer knows who holds
            // the identity.
            lock(&self.flow.inner.state).sent_hash = Some(hash);
            self.flow.inner.platform.mark_in_doubt(&self.payload, &hash);
            Ok(())
        })
    }

    fn progress(&mut self, fraction: f64) {
        let phase = if fraction >= 1.0 { OldPhase::WaitingForNewPhone } else { OldPhase::Sending { progress: fraction } };
        self.flow.set_phase(phase);
    }
}

impl OldPhoneFlow {
    pub fn new(platform: Arc<dyn OldPhonePlatform>, timing: TransferTiming) -> Self {
        Self {
            inner: Arc::new(OldInner {
                platform,
                timing,
                state: Mutex::new(OldState {
                    phase: OldPhase::Idle,
                    payload: None,
                    sent_hash: None,
                    frozen: false,
                    channel: None,
                    transport: None,
                    grace_gen: 0,
                    late_gen: 0,
                    cancelled: false,
                    numbers_rejected: false,
                }),
                decision: Mutex::new(Decision::new()),
            }),
        }
    }

    pub fn phase(&self) -> OldPhase {
        lock(&self.inner.state).phase.clone()
    }

    fn set_phase(&self, phase: OldPhase) {
        lock(&self.inner.state).phase = phase.clone();
        self.inner.platform.phase_changed(&phase);
    }

    fn decision(&self) -> Arc<Decision> {
        lock(&self.inner.decision).clone()
    }

    /// Run the whole flow on a task of the caller's runtime. See [`OldPhoneFlow::run`].
    pub fn start(&self, payload: TransferQrPayload) -> tokio::task::JoinHandle<()> {
        let flow = self.clone();
        tokio::spawn(async move { flow.run(payload).await })
    }

    /// The connection, the handshake, the check number, the snapshot, the answer. Returns when the flow reached a phase that
    /// needs the user (the grace countdown runs on its own task) or ended.
    pub async fn run(&self, payload: TransferQrPayload) {
        {
            let mut st = lock(&self.inner.state);
            if !matches!(st.phase, OldPhase::Idle | OldPhase::Failed(_)) {
                return;
            }
            st.payload = Some(payload.clone());
            st.sent_hash = None;
            st.cancelled = false;
            st.numbers_rejected = false;
        }
        *lock(&self.inner.decision) = Decision::new();
        self.set_phase(OldPhase::Connecting);
        match self.run_inner(&payload).await {
            Ok(_) => {
                let channel = lock(&self.inner.state).channel.clone();
                if let Some(c) = channel {
                    c.close();
                }
                self.start_grace();
            }
            Err(TransferError::OutcomeUnknown) => self.enter_may_have_completed(),
            Err(e) => {
                let (transport, frozen) = {
                    let mut st = lock(&self.inner.state);
                    (st.transport.clone(), std::mem::replace(&mut st.frozen, false))
                };
                if let Some(t) = transport {
                    t.close();
                }
                if frozen {
                    self.inner.platform.resume_after_failed_transfer();
                }
                if !lock(&self.inner.state).cancelled {
                    self.fail(TransferFailure::from_error(&e));
                }
            }
        }
    }

    /// Connect and shake hands, up to [`OLD_ATTEMPTS`] times: on a busy network the first service with the name can be someone
    /// else's, and the platform hands out a candidate it has not tried yet on every call. Only a connection or handshake that
    /// failed is repeated; the user's cancel and everything after the check number are final.
    async fn connect_and_shake_hands(&self, payload: &TransferQrPayload) -> Result<SecureChannel, TransferError> {
        let inner = &self.inner;
        let mut attempt = 1;
        loop {
            let tried = async {
                let transport = inner.platform.connect(&payload.service_name, inner.timing.connect_timeout).await?;
                lock(&inner.state).transport = Some(transport.clone());
                tokio::time::timeout(
                    inner.timing.handshake_timeout_old,
                    SecureChannel::initiate(transport, &payload.public_key, &payload.code, &payload.service_name, None),
                )
                .await
                .map_err(|_| TransferError::TimedOut)?
            }
            .await;
            let error = match tried {
                Ok(channel) => return Ok(channel),
                Err(e) => e,
            };
            let transport = lock(&inner.state).transport.take();
            if let Some(t) = transport {
                t.close();
            }
            let retryable = matches!(error, TransferError::TimedOut | TransferError::HandshakeFailed | TransferError::ConnectionClosed);
            if !retryable || attempt >= OLD_ATTEMPTS || lock(&inner.state).cancelled {
                return Err(error);
            }
            tokio::time::sleep(OLD_RETRY_PAUSE).await;
            if lock(&inner.state).cancelled {
                return Err(error);
            }
            attempt += 1;
        }
    }

    async fn run_inner(&self, payload: &TransferQrPayload) -> Result<[u8; 32], TransferError> {
        let inner = &self.inner;
        let channel = self.connect_and_shake_hands(payload).await?;
        let channel = Arc::new(channel);
        lock(&inner.state).channel = Some(channel.clone());
        self.set_phase(OldPhase::Checking { number: channel.check_number().to_string() });

        // Nothing is read, and nothing is taken offline, before the user has agreed.
        let decision = self.decision();
        if !decision.wait().await {
            let _ = channel.send(&super::frame::TransferFrame::Abort).await;
            return Err(TransferError::Cancelled);
        }
        // Fully offline BEFORE the snapshot is planned: from here no message is handled, acknowledged or sent, so the
        // snapshot is this identity's last state.
        inner.platform.go_offline();
        lock(&inner.state).frozen = true;
        let (plan, files) = inner.platform.plan_snapshot()?;
        let mut hooks = OldSendHooks { flow: self.clone(), payload: payload.clone(), decision };
        session::send(&plan, files, &channel, &mut hooks).await
    }

    // After CONFIRMED -------------------------------------------------------------------------------------------------

    fn start_grace(&self) {
        let secs = self.inner.timing.grace_seconds;
        let gen = {
            let mut st = lock(&self.inner.state);
            st.grace_gen += 1;
            st.grace_gen
        };
        self.set_phase(OldPhase::Grace { seconds_left: secs });
        let flow = self.clone();
        let tick = self.inner.timing.grace_tick;
        tokio::spawn(async move {
            for left in (1..=secs).rev() {
                {
                    let mut st = lock(&flow.inner.state);
                    if st.grace_gen != gen {
                        return;
                    }
                    if matches!(st.phase, OldPhase::Grace { .. }) {
                        st.phase = OldPhase::Grace { seconds_left: left };
                        let p = st.phase.clone();
                        drop(st);
                        flow.inner.platform.phase_changed(&p);
                    }
                }
                tokio::time::sleep(tick).await;
            }
            if lock(&flow.inner.state).grace_gen != gen {
                return;
            }
            flow.erase_now();
        });
    }

    /// Erase this phone now (the end of the grace period, or "Erase now").
    pub fn erase_now(&self) {
        {
            let mut st = lock(&self.inner.state);
            if !matches!(st.phase, OldPhase::Grace { .. } | OldPhase::MayHaveCompleted { .. } | OldPhase::HandedOver) {
                return;
            }
            st.grace_gen += 1;
            st.late_gen += 1;
        }
        self.set_phase(OldPhase::Erasing);
        self.inner.platform.wipe();
        self.set_phase(OldPhase::Finished);
    }

    /// "Stop": the user does not recognise the other device. The data was already handed over, so this phone stays offline and
    /// the user chooses what to do.
    pub fn stop_after_handover(&self) {
        {
            let mut st = lock(&self.inner.state);
            if !matches!(st.phase, OldPhase::Grace { .. }) {
                return;
            }
            st.grace_gen += 1;
        }
        self.set_phase(OldPhase::HandedOver);
    }

    /// After `HandedOver`: the user keeps this phone but gives up the identity that was handed over.
    pub fn reset_identity_and_keep_phone(&self) {
        {
            let mut st = lock(&self.inner.state);
            if st.phase != OldPhase::HandedOver {
                return;
            }
            st.frozen = false;
        }
        self.inner.platform.reset_identity_and_keep_phone();
        self.set_phase(OldPhase::Idle);
    }

    // Outcome unknown -------------------------------------------------------------------------------------------------

    fn enter_may_have_completed(&self) {
        let (channel, gen) = {
            let mut st = lock(&self.inner.state);
            st.late_gen += 1;
            (st.channel.clone(), st.late_gen)
        };
        if let Some(c) = channel {
            c.close();
        }
        self.set_phase(OldPhase::MayHaveCompleted { checking: false });
        self.spawn_late_loop(gen);
    }

    fn spawn_late_loop(&self, gen: u64) {
        let flow = self.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + flow.inner.timing.late_check_window;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(flow.inner.timing.late_check_interval).await;
                if lock(&flow.inner.state).late_gen != gen {
                    return;
                }
                flow.check_once().await;
            }
        });
    }

    /// A restarted app that finds the "in doubt" flag: the old phone is in `MayHaveCompleted` again, with the material it
    /// kept for a late question (`TransferResumeStore`).
    pub fn resume_in_doubt(&self, payload: TransferQrPayload, sent_hash: [u8; 32]) {
        let gen = {
            let mut st = lock(&self.inner.state);
            st.payload = Some(payload);
            st.sent_hash = Some(sent_hash);
            st.frozen = true;
            st.late_gen += 1;
            st.late_gen
        };
        self.set_phase(OldPhase::MayHaveCompleted { checking: false });
        self.spawn_late_loop(gen);
    }

    /// "Check again": a fresh connection to the new phone (same QR material) to ask whether it committed. Only a CONFIRMED
    /// carrying our own snapshot hash counts.
    pub async fn check_again(&self) {
        self.check_once().await;
    }

    async fn check_once(&self) {
        let (payload, hash) = {
            let mut st = lock(&self.inner.state);
            if st.phase != (OldPhase::MayHaveCompleted { checking: false }) {
                return;
            }
            let (Some(p), Some(h)) = (st.payload.clone(), st.sent_hash) else { return };
            st.phase = OldPhase::MayHaveCompleted { checking: true };
            (p, h)
        };
        self.inner.platform.phase_changed(&OldPhase::MayHaveCompleted { checking: true });
        if Self::ask_new_phone(&*self.inner.platform, self.inner.timing, &payload, &hash).await {
            // The new phone committed and now knows it was heard. Erase.
            self.set_phase(OldPhase::Grace { seconds_left: 0 });
            self.erase_now();
        } else if matches!(self.phase(), OldPhase::MayHaveCompleted { .. }) {
            self.set_phase(OldPhase::MayHaveCompleted { checking: false });
        }
    }

    /// One fresh connection (a new handshake with the same QR material) that asks the new phone whether it committed this
    /// snapshot. True only on a CONFIRMED carrying our own hash. Also used after a relaunch.
    pub async fn ask_new_phone(
        platform: &dyn OldPhonePlatform,
        timing: TransferTiming,
        payload: &TransferQrPayload,
        hash: &[u8; 32],
    ) -> bool {
        let Ok(transport) = platform.connect(&payload.service_name, timing.late_ask_timeout).await else { return false };
        let channel = tokio::time::timeout(
            timing.late_ask_timeout,
            SecureChannel::initiate(transport.clone(), &payload.public_key, &payload.code, &payload.service_name, None),
        )
        .await;
        let Ok(Ok(channel)) = channel else {
            transport.close();
            return false;
        };
        let ok = session::ask_for_late_confirmation(&channel, *hash).await.is_ok();
        channel.close();
        ok
    }

    /// "The transfer did not work on the new phone": the user looked, the new phone shows an error or an empty app. This phone
    /// comes back online.
    pub fn transfer_did_not_happen(&self) {
        {
            let mut st = lock(&self.inner.state);
            if !matches!(st.phase, OldPhase::MayHaveCompleted { .. }) {
                return;
            }
            st.late_gen += 1;
            st.frozen = false;
        }
        self.inner.platform.resume_after_failed_transfer();
        self.set_phase(OldPhase::Idle);
    }

    // User decisions --------------------------------------------------------------------------------------------------

    /// "The numbers match."
    pub fn confirm_check_number(&self) {
        self.decision().decide(true);
    }

    /// "The numbers are different."
    pub fn reject_check_number(&self) {
        lock(&self.inner.state).numbers_rejected = true;
        self.decision().decide(false);
        self.fail(TransferFailure::NumbersDiffer);
    }

    pub fn cancel(&self) {
        let (channel, transport, frozen) = {
            let mut st = lock(&self.inner.state);
            if matches!(
                st.phase,
                OldPhase::Grace { .. } | OldPhase::Erasing | OldPhase::Finished | OldPhase::MayHaveCompleted { .. } | OldPhase::HandedOver
            ) {
                return;
            }
            st.cancelled = true;
            (st.channel.clone(), st.transport.clone(), std::mem::replace(&mut st.frozen, false))
        };
        self.decision().decide(false);
        if let Some(c) = channel {
            c.close();
        }
        if let Some(t) = transport {
            t.close();
        }
        if frozen {
            self.inner.platform.resume_after_failed_transfer();
        }
        self.set_phase(OldPhase::Idle);
    }

    fn fail(&self, failure: TransferFailure) {
        let (channel, failure) = {
            let st = lock(&self.inner.state);
            // Whatever the abort of the run task reports, the user's "different" is the reason.
            let failure = if st.numbers_rejected { TransferFailure::NumbersDiffer } else { failure };
            match st.phase {
                OldPhase::Erasing | OldPhase::Finished | OldPhase::Grace { .. } | OldPhase::MayHaveCompleted { .. } | OldPhase::HandedOver => {
                    return;
                }
                // The user's "different" is the real reason, not the abort that follows.
                OldPhase::Failed(TransferFailure::NumbersDiffer) => return,
                _ => {}
            }
            (st.channel.clone(), failure)
        };
        if let Some(c) = channel {
            c.close();
        }
        self.set_phase(OldPhase::Failed(failure));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// New phone
// ---------------------------------------------------------------------------------------------------------------------

/// Where the new phone is.
#[derive(Debug, Clone, PartialEq)]
pub enum NewPhase {
    Idle,
    Waiting,
    Checking { number: String },
    Receiving { progress: f64 },
    Importing,
    Finished,
    /// The snapshot is committed and this phone holds the identity, but the old phone was not told. It must be erased; this
    /// phone stays offline.
    CommittedUnconfirmed,
    Failed(TransferFailure),
}

/// What the new phone's platform provides.
pub trait NewPhonePlatform: Send + Sync + 'static {
    /// The fresh install's throw away identity must not stay online while the imported one is about to replace it
    /// (`holdRelays(.transferIn)`). Called when the flow starts.
    fn hold_relays(&self);
    /// Nothing was committed and the flow is over: the fresh install may be online again.
    fn release_relays_after_failure(&self);
    /// The old phone was told (or the user said it is erased): connect with the imported identity.
    fn go_online(&self);
    /// Publish the service (Bonjour or NSD) and accept connections; each one goes to [`NewPhoneFlow::handle_connection`].
    fn start_listening(&self, service_name: &str) -> Result<(), TransferError>;
    fn stop_listening(&self);
    /// Where the encrypted spool of the received stream lives (a cache directory excluded from backups).
    fn spool_dir(&self) -> PathBuf;
    fn available_space(&self) -> Option<u64>;
    /// Import the verified snapshot in one transaction. Blocking.
    fn apply(&self, source: &dyn ChunkSource, summary: &SnapshotSummary) -> Result<(), SnapshotError>;
    /// Right BEFORE `apply` writes anything. A transfer persists the "in doubt, role new" flag here, so that a process that dies
    /// between the import and `committed` restarts in doubt instead of online with an identity the old phone may still hold. A
    /// linking has no such flag and does nothing.
    fn committing(&self, kind: SnapshotKind);
    /// `apply` failed and rolled back: take back what `committing` persisted.
    fn commit_failed(&self);
    /// Right after a successful import: from here this phone holds the identity. Persist it durably BEFORE anything can fail
    /// (a transfer: the "in doubt" flag with role new), adopt the imported state and stay off the relays.
    fn committed(&self, kind: SnapshotKind, hash: &[u8; 32]);
    /// "Erase this copy and start over" (the copy was never online).
    fn erase_this_phone(&self);
    /// Linking only: the data was imported but the main device was not told, so it will not publish this device. This device
    /// never went online; it erases its copy.
    fn abandon_unconfirmed_link(&self);
    fn phase_changed(&self, _phase: &NewPhase) {}
}

struct NewState {
    phase: NewPhase,
    kind: SnapshotKind,
    qr: Option<String>,
    material: Option<(TransferQrPayload, [u8; 32])>,
    committed_hash: Option<[u8; 32]>,
    channel: Option<Arc<SecureChannel>>,
    attempts: FailedAttemptCounter,
    /// Connections whose handshake is running, with the id each got on arrival (at most `max_handshakes`).
    handshakes_in_flight: Vec<(u64, Arc<dyn Transport>)>,
    next_connection: u64,
    /// Which QR code the lifetime timer belongs to.
    qr_gen: u64,
    /// The QR code expired while a handshake was running: renew when it ends.
    renew_pending: bool,
    /// A late question is being answered (only one may settle the outcome).
    late_answering: bool,
    late_gen: u64,
    cancelled: bool,
    /// The user said the check numbers differ. Set before the decision wakes the run task, so the abort that follows can never be
    /// shown instead: a possible man in the middle must not turn into a generic "cancelled".
    numbers_rejected: bool,
}

struct NewInner {
    platform: Arc<dyn NewPhonePlatform>,
    timing: TransferTiming,
    state: Mutex<NewState>,
    decision: Mutex<Arc<Decision>>,
}

/// The new phone's side. The listener exists only between `start` and the end of the flow, plus a window after a commit whose
/// confirmation could not be sent.
#[derive(Clone)]
pub struct NewPhoneFlow {
    inner: Arc<NewInner>,
}

struct NewReceiveHooks {
    flow: NewPhoneFlow,
    kind: SnapshotKind,
}

impl ReceiveHooks for NewReceiveHooks {
    fn progress(&mut self, fraction: f64) {
        self.flow.set_phase(NewPhase::Receiving { progress: fraction });
    }
    fn importing(&mut self) {
        self.flow.set_phase(NewPhase::Importing);
    }
    fn available_space(&mut self) -> Option<u64> {
        self.flow.inner.platform.available_space()
    }
    fn apply<'a>(&'a mut self, source: &'a dyn ChunkSource, summary: &'a SnapshotSummary) -> BoxFut<'a, Result<(), SnapshotError>> {
        Box::pin(async move {
            let platform = &self.flow.inner.platform;
            platform.committing(self.kind);
            if let Err(e) = platform.apply(source, summary) {
                platform.commit_failed();
                return Err(e);
            }
            // Committed. From here this phone holds the identity.
            lock(&self.flow.inner.state).committed_hash = Some(summary.hash);
            platform.committed(self.kind, &summary.hash);
            Ok(())
        })
    }
}

impl NewPhoneFlow {
    pub fn new(platform: Arc<dyn NewPhonePlatform>, timing: TransferTiming) -> Self {
        Self {
            inner: Arc::new(NewInner {
                platform,
                timing,
                state: Mutex::new(NewState {
                    phase: NewPhase::Idle,
                    kind: SnapshotKind::Transfer,
                    qr: None,
                    material: None,
                    committed_hash: None,
                    channel: None,
                    attempts: FailedAttemptCounter::with_limits(timing.total_failure_limit, timing.source_failure_limit),
                    handshakes_in_flight: Vec::new(),
                    next_connection: 0,
                    qr_gen: 0,
                    renew_pending: false,
                    late_answering: false,
                    late_gen: 0,
                    cancelled: false,
                    numbers_rejected: false,
                }),
                decision: Mutex::new(Decision::new()),
            }),
        }
    }

    pub fn phase(&self) -> NewPhase {
        lock(&self.inner.state).phase.clone()
    }

    /// The text of the QR code to show while the phase is `Waiting`.
    pub fn qr_text(&self) -> Option<String> {
        lock(&self.inner.state).qr.clone()
    }

    fn set_phase(&self, phase: NewPhase) {
        lock(&self.inner.state).phase = phase.clone();
        self.inner.platform.phase_changed(&phase);
    }

    fn decision(&self) -> Arc<Decision> {
        lock(&self.inner.decision).clone()
    }

    /// Show the QR code and listen. `kind` is `Transfer` (this phone replaces the old one) or `LinkedDevice` (this phone becomes
    /// one more device of the account, the main device stays); a linking passes its own device public key for the QR code.
    pub fn start(&self, kind: SnapshotKind, device_public: Option<[u8; 33]>) {
        {
            let mut st = lock(&self.inner.state);
            if !matches!(st.phase, NewPhase::Idle | NewPhase::Failed(_)) {
                return;
            }
            st.kind = kind;
            st.attempts = self.fresh_counter();
            st.committed_hash = None;
            st.handshakes_in_flight.clear();
            st.renew_pending = false;
            st.late_answering = false;
            st.cancelled = false;
            st.numbers_rejected = false;
        }
        *lock(&self.inner.decision) = Decision::new();
        self.inner.platform.hold_relays();
        let (mut payload, private) = TransferQrPayload::make();
        payload.device_public = device_public;
        let gen = {
            let mut st = lock(&self.inner.state);
            st.qr = Some(payload.encoded());
            st.material = Some((payload.clone(), private));
            st.qr_gen += 1;
            st.qr_gen
        };
        self.set_phase(NewPhase::Waiting);
        if self.inner.platform.start_listening(&payload.service_name).is_err() {
            self.fail(TransferFailure::Other);
            return;
        }
        self.spawn_qr_timer(gen);
    }

    fn fresh_counter(&self) -> FailedAttemptCounter {
        FailedAttemptCounter::with_limits(self.inner.timing.total_failure_limit, self.inner.timing.source_failure_limit)
    }

    /// A shown code is worth only `qr_lifetime`: a photo of it is useless afterwards.
    fn spawn_qr_timer(&self, gen: u64) {
        let flow = self.clone();
        let lifetime = self.inner.timing.qr_lifetime;
        tokio::spawn(async move {
            tokio::time::sleep(lifetime).await;
            flow.renew_qr_if_due(Some(gen));
        });
    }

    /// Replace the QR material (new key, code and service name) while the phone waits. `gen` is the code whose timer fired; `None`
    /// is the end of a handshake that held the renewal back. Never in any other phase: `CommittedUnconfirmed` needs the old
    /// material for the late question, and a phone that is checking or receiving has its peer already.
    fn renew_qr_if_due(&self, gen: Option<u64>) {
        let payload = {
            let mut st = lock(&self.inner.state);
            let due = match gen {
                Some(g) => st.qr_gen == g,
                None => st.renew_pending,
            };
            if !due || st.phase != NewPhase::Waiting {
                return;
            }
            if !st.handshakes_in_flight.is_empty() {
                st.renew_pending = true;
                return;
            }
            st.renew_pending = false;
            let device_public = st.material.as_ref().and_then(|m| m.0.device_public);
            if let Some((_, old_private)) = st.material.as_mut() {
                old_private.zeroize();
            }
            let (mut payload, private) = TransferQrPayload::make();
            payload.device_public = device_public;
            st.qr = Some(payload.encoded());
            st.material = Some((payload.clone(), private));
            st.qr_gen += 1;
            (payload, st.qr_gen)
        };
        let (payload, gen) = payload;
        self.inner.platform.stop_listening();
        if self.inner.platform.start_listening(&payload.service_name).is_err() {
            self.fail(TransferFailure::Other);
            return;
        }
        // The phase is the same, the code is not: the platform shows `qr_text()` again.
        self.inner.platform.phase_changed(&NewPhase::Waiting);
        self.spawn_qr_timer(gen);
    }

    /// Hang up every connection that is still shaking hands.
    fn close_handshakes(&self) {
        let open = std::mem::take(&mut lock(&self.inner.state).handshakes_in_flight);
        for (_, t) in open {
            t.close();
        }
    }

    /// A handshake ended without a channel: count it against its source and the total, then let a held back renewal go.
    fn handshake_failed(&self, id: u64, source: Option<&str>) {
        let (limit, committed) = {
            let mut st = lock(&self.inner.state);
            st.handshakes_in_flight.retain(|(i, _)| *i != id);
            // Connections closed because another one won, or because the flow ended, are not an attack.
            if !matches!(st.phase, NewPhase::Waiting | NewPhase::CommittedUnconfirmed) {
                return;
            }
            // After a commit the phone stays committed-unconfirmed: too many attempts only closes the late window.
            let limit = st.attempts.record_failure(source);
            (limit, st.phase == NewPhase::CommittedUnconfirmed)
        };
        match (limit, committed) {
            (true, true) => self.inner.platform.stop_listening(),
            (true, false) => self.fail(TransferFailure::TooManyAttempts),
            _ => self.renew_qr_if_due(None),
        }
    }

    /// A connection arrived on the listener. Up to `max_handshakes` handshakes run at once; the first one that succeeds wins and
    /// the others are closed. A source that failed too often, and every connection beyond the free places, is closed unanswered.
    pub async fn handle_connection(&self, transport: Arc<dyn Transport>) {
        let source = transport.remote_label();
        let admitted = {
            let mut st = lock(&self.inner.state);
            let open = matches!(st.phase, NewPhase::Waiting | NewPhase::CommittedUnconfirmed);
            if !open || st.attempts.is_blocked(source.as_deref()) || st.handshakes_in_flight.len() >= self.inner.timing.max_handshakes {
                None
            } else {
                st.next_connection += 1;
                let id = st.next_connection;
                st.handshakes_in_flight.push((id, transport.clone()));
                Some((id, st.phase == NewPhase::CommittedUnconfirmed))
            }
        };
        let Some((id, late)) = admitted else {
            transport.close();
            return;
        };
        if late {
            self.run_late(transport, id, source).await;
        } else {
            self.run(transport, id, source).await;
        }
    }

    /// Handshake with a hard timeout. A failure here is one bad connection, not the end of the transfer.
    async fn handshake(&self, transport: &Arc<dyn Transport>) -> Option<Arc<SecureChannel>> {
        let (payload, mut private) = lock(&self.inner.state).material.clone()?;
        let result = tokio::time::timeout(
            self.inner.timing.handshake_timeout_new,
            SecureChannel::respond_with_first_byte_timeout(
                transport.clone(),
                &private,
                &payload.code,
                &payload.service_name,
                None,
                self.inner.timing.first_byte_timeout,
            ),
        )
        .await;
        private.zeroize();
        match result {
            Ok(Ok(c)) => Some(Arc::new(c)),
            _ => {
                transport.close();
                None
            }
        }
    }

    async fn run(&self, transport: Arc<dyn Transport>, id: u64, source: Option<String>) {
        let Some(channel) = self.handshake(&transport).await else {
            self.handshake_failed(id, source.as_deref());
            return;
        };
        // The first handshake to get here wins. Checking and setting the phase happen under one lock, so two that finish together
        // cannot both win.
        let phase = NewPhase::Checking { number: channel.check_number().to_string() };
        let losers = {
            let mut st = lock(&self.inner.state);
            st.handshakes_in_flight.retain(|(i, _)| *i != id);
            if st.phase != NewPhase::Waiting {
                None
            } else {
                st.channel = Some(channel.clone());
                st.phase = phase.clone();
                st.renew_pending = false;
                Some(std::mem::take(&mut st.handshakes_in_flight))
            }
        };
        let Some(losers) = losers else {
            channel.close();
            return;
        };
        for (_, t) in losers {
            t.close();
        }
        // Handshake done: nobody else may connect any more.
        self.inner.platform.stop_listening();
        self.inner.platform.phase_changed(&phase);
        let kind = lock(&self.inner.state).kind;
        let result = async {
            if !self.decision().wait().await {
                let _ = channel.send(&super::frame::TransferFrame::Abort).await;
                return Err(TransferError::Cancelled);
            }
            let spool = EncryptedChunkSpool::new(&self.inner.platform.spool_dir())?;
            let mut hooks = NewReceiveHooks { flow: self.clone(), kind };
            session::receive(&channel, &spool, &mut hooks, Some(kind)).await
        }
        .await;
        channel.close();
        let committed = lock(&self.inner.state).committed_hash.is_some();
        match result {
            Ok(()) => {
                // CONFIRMED was sent: the old phone is erasing itself. Only now go online.
                self.inner.platform.go_online();
                self.set_phase(NewPhase::Finished);
            }
            Err(_) if committed => self.committed_but_unconfirmed(kind),
            Err(e) => {
                if !lock(&self.inner.state).cancelled {
                    self.fail(TransferFailure::from_error(&e));
                }
            }
        }
    }

    fn committed_but_unconfirmed(&self, kind: SnapshotKind) {
        if kind == SnapshotKind::LinkedDevice {
            self.abandon_unconfirmed_link();
        } else {
            self.enter_committed_unconfirmed();
        }
    }

    /// Linking only: erase the copy, the user starts again.
    fn abandon_unconfirmed_link(&self) {
        self.inner.platform.stop_listening();
        {
            let mut st = lock(&self.inner.state);
            st.committed_hash = None;
            st.qr = None;
        }
        self.inner.platform.abandon_unconfirmed_link();
        self.set_phase(NewPhase::Failed(TransferFailure::ConnectionLost));
        self.inner.platform.release_relays_after_failure();
    }

    fn enter_committed_unconfirmed(&self) {
        self.inner.platform.stop_listening();
        let gen = {
            let mut st = lock(&self.inner.state);
            st.qr = None;
            st.attempts = self.fresh_counter();
            st.late_answering = false;
            st.late_gen += 1;
            st.late_gen
        };
        self.set_phase(NewPhase::CommittedUnconfirmed);
        // Offer the old phone a way to learn the outcome: the same service, the same keys, for a short window.
        let service = lock(&self.inner.state).material.as_ref().map(|m| m.0.service_name.clone());
        if let Some(service) = service {
            let _ = self.inner.platform.start_listening(&service);
        }
        let flow = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(flow.inner.timing.late_window_new).await;
            if lock(&flow.inner.state).late_gen == gen {
                flow.inner.platform.stop_listening();
            }
        });
    }

    /// A connection while committed unconfirmed: answer the old phone's question.
    async fn run_late(&self, transport: Arc<dyn Transport>, id: u64, source: Option<String>) {
        let hash = lock(&self.inner.state).committed_hash;
        let channel = self.handshake(&transport).await;
        let (Some(channel), Some(hash)) = (channel, hash) else {
            self.handshake_failed(id, source.as_deref());
            return;
        };
        // One question settles the outcome; a second old phone that got through meanwhile is sent away.
        let claimed = {
            let mut st = lock(&self.inner.state);
            st.handshakes_in_flight.retain(|(i, _)| *i != id);
            let free = st.phase == NewPhase::CommittedUnconfirmed && !st.late_answering;
            if free {
                st.late_answering = true;
            }
            free
        };
        if !claimed {
            channel.close();
            return;
        }
        match session::answer_late_confirmation(&channel, hash).await {
            Ok(()) => {
                channel.close();
                // The old phone heard it: it erases itself. Go online.
                self.inner.platform.stop_listening();
                lock(&self.inner.state).late_gen += 1;
                self.inner.platform.go_online();
                self.set_phase(NewPhase::Finished);
            }
            Err(_) => {
                channel.close();
                let stop = {
                    let mut st = lock(&self.inner.state);
                    st.late_answering = false;
                    st.attempts.record_failure(source.as_deref())
                };
                if stop {
                    self.inner.platform.stop_listening();
                }
            }
        }
    }

    /// What a relaunch needs to answer the old phone's late question again (PROTOCOL 21.3, rule 5): the QR material of this transfer.
    /// Only while the flow holds it (after `start`); the host keeps it sealed, together with the hash it was given at `committed`.
    pub fn resume_material(&self) -> Option<(TransferQrPayload, [u8; 32])> {
        lock(&self.inner.state).material.clone()
    }

    /// After a relaunch of a phone that committed but could not confirm: hold the relays, show `CommittedUnconfirmed` and listen on the
    /// same service with the same key and code for the late window, exactly as `enter_committed_unconfirmed` did before the relaunch.
    pub fn resume_committed(&self, kind: SnapshotKind, payload: TransferQrPayload, private: [u8; 32], hash: [u8; 32]) {
        {
            let mut st = lock(&self.inner.state);
            st.kind = kind;
            st.material = Some((payload, private));
            st.committed_hash = Some(hash);
            st.cancelled = false;
        }
        self.inner.platform.hold_relays();
        self.enter_committed_unconfirmed();
    }

    /// "I erased the old phone." The user took the other copy of the identity out of play; this phone goes online.
    pub fn old_phone_is_erased(&self) {
        self.inner.platform.stop_listening();
        lock(&self.inner.state).late_gen += 1;
        self.inner.platform.go_online();
        self.set_phase(NewPhase::Finished);
    }

    /// "Start over": erase the copy on this phone (it was never online) and return to a fresh install.
    pub fn erase_this_phone(&self) {
        self.inner.platform.stop_listening();
        {
            let mut st = lock(&self.inner.state);
            st.late_gen += 1;
            st.committed_hash = None;
            st.material = None;
            st.qr = None;
        }
        self.inner.platform.erase_this_phone();
        self.set_phase(NewPhase::Idle);
    }

    /// "The numbers match."
    pub fn confirm_check_number(&self) {
        self.decision().decide(true);
    }

    /// "The numbers are different."
    pub fn reject_check_number(&self) {
        lock(&self.inner.state).numbers_rejected = true;
        self.decision().decide(false);
        self.fail(TransferFailure::NumbersDiffer);
    }

    pub fn cancel(&self) {
        if self.phase() == NewPhase::CommittedUnconfirmed {
            return; // nothing to cancel: it is done
        }
        self.decision().decide(false);
        let channel = {
            let mut st = lock(&self.inner.state);
            st.cancelled = true;
            st.channel.clone()
        };
        if let Some(c) = channel {
            c.close();
        }
        self.close_handshakes();
        self.inner.platform.stop_listening();
        if self.phase() != NewPhase::Finished {
            self.set_phase(NewPhase::Idle);
            self.inner.platform.release_relays_after_failure();
        }
    }

    fn fail(&self, failure: TransferFailure) {
        self.inner.platform.stop_listening();
        let (channel, committed, failure) = {
            let mut st = lock(&self.inner.state);
            // The user's "different" is the real reason, not the abort that follows (the Swift receive flow lacks this guard:
            // it ends up showing "cancelled"; fixed there too).
            if st.phase == NewPhase::Failed(TransferFailure::NumbersDiffer) {
                return;
            }
            // A late abort of the run task must not replace it either: it is decided by the user's flag, not by who gets here first.
            let failure = if st.numbers_rejected { TransferFailure::NumbersDiffer } else { failure };
            st.qr = None;
            (st.channel.clone(), st.committed_hash.is_some(), failure)
        };
        if let Some(c) = channel {
            c.close();
        }
        self.close_handshakes();
        self.set_phase(NewPhase::Failed(failure));
        // Nothing was committed (a commit goes through `committed_but_unconfirmed`): the fresh install may be online again.
        if !committed {
            self.inner.platform.release_relays_after_failure();
        }
    }
}
