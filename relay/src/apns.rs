//! APNs (Apple Push Notification service) client — token-auth flavour.
//!
//! Pizzini's threat model forbids putting any peer information in the
//! push payload. The body is the literal string `"New message"` and
//! nothing else: no sender, no peer-id, no fingerprint, no message
//! bytes. The push is a *wake-up*; the app fetches the actual ciphertext
//! over the relay once it is foregrounded.
//!
//! Why so paranoid: the iOS notification database is plaintext on disk
//! and has been used (Cellebrite / FBI, April 2026, CVE-2026-28950) to
//! recover deleted Signal messages from a seized iPhone. Apple patched
//! the extraction path in 26.4.2 / 18.7.8 but the database itself
//! remains. Anything we put in the payload sits there in cleartext, plus
//! at Apple, plus on the wire to APNs (TLS to Apple, but Apple sees it).
//!
//! Retention hardening (F-PUSH-03): every wake-up also carries the same
//! static `apns-collapse-id`, so a new push *replaces* the previous one
//! in Notification Center instead of stacking. The visible Notification
//! Center therefore shows at most one Pizzini record — the latest —
//! rather than a per-message arrival timeline, which is exactly the
//! metadata a CVE-2026-28950-style forensic pass would otherwise
//! harvest from the visible surface. On patched iOS the replaced record
//! is dropped from the underlying store too; on the pre-fix builds this
//! CVE is about, the store may still retain replaced records (that IS
//! the bug), so the collapse ID bounds the visible timeline but not the
//! forensic one there — see the residual in docs/security-audit. Side
//! effect: while the device is unreachable APNs stores only the newest
//! wake-up per collapse ID, so the app-side badge bump can undercount a
//! burst; the main app resyncs the true count on next launch (see the
//! iOS NotificationService extension). The ID is one static string for
//! every user, so it tells Apple nothing the topic header didn't.
//!
//! Auth: token-based (ES256 JWT, `.p8` provider key). The JWT is cached
//! for 50 minutes — Apple permits up to 60 — and re-signed lazily when
//! it expires.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::Serialize;
use tokio::sync::Mutex;

const JWT_TTL_SECS: u64 = 50 * 60;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Static config — derived from env once at startup. `bundle_id` is the
/// `apns-topic` header (must match the iOS app's bundle identifier).
#[derive(Clone)]
pub struct ApnsConfig {
    pub team_id: String,
    pub key_id: String,
    pub bundle_id: String,
    pub key_path: PathBuf,
    pub endpoint: ApnsEndpoint,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ApnsEndpoint {
    Sandbox,
    Production,
    /// Try the environment that last worked for this device token, else
    /// Production first; on `400 BadDeviceToken` retry the other one.
    /// One relay then serves App Store/TestFlight builds (production
    /// tokens) and Xcode development builds (sandbox tokens) alike. A
    /// device token is bound to exactly one environment, so the wrong one
    /// fails cleanly with BadDeviceToken and nothing is delivered twice.
    Auto,
}

impl ApnsEndpoint {
    fn host(self) -> &'static str {
        match self {
            ApnsEndpoint::Sandbox => "https://api.sandbox.push.apple.com",
            ApnsEndpoint::Production | ApnsEndpoint::Auto => "https://api.push.apple.com",
        }
    }
}

/// Order in which to try the APNs environments for one device token.
/// Fixed modes try exactly their own environment. `Auto` tries the
/// environment remembered for this token first, then the other one.
fn try_order(mode: ApnsEndpoint, remembered: Option<ApnsEndpoint>) -> Vec<ApnsEndpoint> {
    match mode {
        ApnsEndpoint::Production => vec![ApnsEndpoint::Production],
        ApnsEndpoint::Sandbox => vec![ApnsEndpoint::Sandbox],
        ApnsEndpoint::Auto => match remembered {
            Some(ApnsEndpoint::Sandbox) => vec![ApnsEndpoint::Sandbox, ApnsEndpoint::Production],
            _ => vec![ApnsEndpoint::Production, ApnsEndpoint::Sandbox],
        },
    }
}

/// APNs answers a token from the other environment with
/// `400 {"reason":"BadDeviceToken"}`. Only that answer justifies trying
/// the other environment; every other rejection is final.
fn is_wrong_environment(status: u16, reason: &str) -> bool {
    status == 400 && reason.contains("BadDeviceToken")
}

/// What one wake-up came to, after the retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApnsOutcome {
    Delivered,
    /// The token is dead: `410`, or `BadDeviceToken` from both environments.
    /// The caller drops the registration.
    Gone,
    /// APNs refused the provider token (`401`, `403`): the relay's key, key
    /// id or team id is wrong. Nothing about the device.
    AuthRejected(String),
    Failed(String),
}

/// A refused request: status (0 for a transport failure), the reason APNs gave
/// and how long it asked us to wait.
struct Rejection {
    status: u16,
    reason: String,
    retry_after: Option<Duration>,
}

impl Rejection {
    fn transport(what: String) -> Self {
        Rejection { status: 0, reason: what, retry_after: None }
    }

    /// Worth another try: nothing reached APNs, or it is busy or failing.
    fn is_transient(&self) -> bool {
        self.status == 0 || self.status == 429 || (500..=599).contains(&self.status)
    }
}

/// Pauses before the second and third attempt of a transient failure.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(8)];
/// The longest pause a `Retry-After` header can ask for: the wake-up holds a
/// place of the push gate while it waits.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(30);

/// The `reason` of an APNs error body. Only a short word is taken over, so that
/// nothing else of a response can reach the log.
fn reason_of(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string))
        .filter(|r| r.len() <= 64 && r.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Upper bound for the per-token environment memory in `Auto` mode. The
/// map is in memory only and simply starts over when full; a forgotten
/// token costs one extra request on its next wake-up.
const ENV_MEMORY_CAP: usize = 10_000;

/// F-PUSH-02: how long (seconds) APNs may hold an undelivered wake-up before
/// discarding it. Sent as the `apns-expiration` header (an absolute UNIX
/// time, `now + this`). Without it APNs stores-and-redelivers indefinitely,
/// which (a) re-couples delivery time to the device's reconnect — partly
/// defeating `PUSH_JITTER` — and (b) can fire a "ghost" wake-up for a message
/// the relay's offline queue already dropped on TTL. This MUST stay well
/// below the relay's offline-queue TTL so a push can never outlive the
/// message it nudges for. 5 minutes covers a brief network/Tor reconnect blip
/// while keeping the store-and-forward window small. (A real-device tradeoff
/// — shorter favours privacy, longer favours background deliverability.)
const PUSH_EXPIRATION_SECS: u64 = 300;

/// Absolute `apns-expiration` value for a wake-up sent at `now_secs`.
fn push_expiration_at(now_secs: u64) -> u64 {
    now_secs.saturating_add(PUSH_EXPIRATION_SECS)
}

/// F-PUSH-03: static collapse key shared by every wake-up. MUST stay a
/// single constant — a per-peer or per-message value would hand Apple
/// (and the on-device notification store) a correlation handle the
/// content-free payload was designed to withhold. APNs caps collapse
/// IDs at 64 bytes.
const COLLAPSE_ID: &str = "new-message";

/// The wake-up's static + time-derived request headers, excluding the
/// per-request `apns-topic` (bundle id) and `authorization` (JWT).
/// Extracted from `send_wakeup` — like `wakeup_body()` — so the
/// F-PUSH-02 expiration and F-PUSH-03 collapse-id invariants are
/// compile-coupled to a unit-testable surface instead of living as
/// untested call-site side effects: dropping any entry now fails a
/// whole-value assertion rather than silently reverting behaviour with
/// green CI.
fn wakeup_headers(now_secs: u64) -> [(&'static str, String); 3] {
    [
        ("apns-push-type", "alert".to_string()),
        // F-PUSH-02: bound how long APNs may store-and-redeliver this
        // wake-up so it can't outlive the queued message or re-couple
        // delivery timing to the device's reconnect.
        ("apns-expiration", push_expiration_at(now_secs).to_string()),
        // F-PUSH-03: successive wake-ups replace each other in
        // Notification Center — see the module docs.
        ("apns-collapse-id", COLLAPSE_ID.to_string()),
    ]
}

/// The one and only push payload. Extracted from `send_wakeup` so the
/// "content-free literal" invariant is unit-testable: any field added
/// here must consciously update the pinned test below, the threat
/// model, and CONTRIBUTING.md's threat-model-adjacent UX rules.
fn wakeup_body() -> serde_json::Value {
    // `mutable-content: 1` makes iOS invoke the app's Notification
    // Service Extension before displaying. The extension reads the
    // locally stored unread count from the shared App Group container,
    // increments it, and stamps the right `badge` on the notification.
    // We deliberately do NOT send a `badge` field here — the relay
    // doesn't know (and shouldn't know) the recipient's per-peer unread
    // count, and APNs only accepts absolute values. Letting the device
    // do the math keeps the count out of Apple's logs.
    serde_json::json!({
        "aps": {
            "alert": "New message",
            "sound": "default",
            "mutable-content": 1
        }
    })
}

impl ApnsConfig {
    /// Reads APNS_AUTH_KEY_PATH / APNS_TEAM_ID / APNS_KEY_ID. Returns
    /// `Ok(None)` when none are set (push disabled), and `Err` when the
    /// set is partially specified — that's almost certainly a config
    /// mistake we'd rather surface loudly.
    pub fn from_env() -> Result<Option<Self>, String> {
        let key_path = std::env::var("APNS_AUTH_KEY_PATH").ok();
        let team_id = std::env::var("APNS_TEAM_ID").ok();
        let key_id = std::env::var("APNS_KEY_ID").ok();
        let any = key_path.is_some() || team_id.is_some() || key_id.is_some();
        let all = key_path.is_some() && team_id.is_some() && key_id.is_some();
        if !any {
            return Ok(None);
        }
        if !all {
            return Err(
                "APNs partially configured. Set all of APNS_AUTH_KEY_PATH, \
                 APNS_TEAM_ID, APNS_KEY_ID — or none."
                    .into(),
            );
        }
        // `APNS_ENDPOINT` must be set explicitly once APNs keys are
        // configured. Silently defaulting to Sandbox here means a
        // production/TestFlight build (whose device tokens are bound
        // to one APNs environment) gets `BadDeviceToken` rejections
        // the moment the two sides drift — with no operator-visible
        // signal. Fail closed: an APNs deployment with no explicit
        // environment is a misconfiguration, not a Sandbox default.
        let endpoint = match std::env::var("APNS_ENDPOINT").as_deref() {
            Ok("production") | Ok("prod") => ApnsEndpoint::Production,
            Ok("sandbox") | Ok("dev") => ApnsEndpoint::Sandbox,
            Ok("auto") => ApnsEndpoint::Auto,
            Ok(other) => {
                return Err(format!(
                    "APNS_ENDPOINT={other:?} is not recognised. Set it to \
                     'production', 'sandbox' or 'auto' explicitly."
                ));
            }
            Err(_) => {
                return Err(
                    "APNs is configured (APNS_AUTH_KEY_PATH / APNS_TEAM_ID / \
                     APNS_KEY_ID set) but APNS_ENDPOINT is unset. Set it to \
                     'production' or 'sandbox' explicitly — the relay will \
                     not guess, because a wrong guess silently breaks every \
                     wake-up push."
                        .into(),
                );
            }
        };
        let bundle_id =
            std::env::var("APNS_TOPIC").unwrap_or_else(|_| "com.bytepotato.pizzini".to_string());
        Ok(Some(Self {
            team_id: team_id.unwrap(),
            key_id: key_id.unwrap(),
            bundle_id,
            key_path: PathBuf::from(key_path.unwrap()),
            endpoint,
        }))
    }
}

#[derive(Clone)]
pub struct ApnsClient {
    cfg: ApnsConfig,
    signing_key: Arc<EcdsaKeyPair>,
    http: reqwest::Client,
    cached_jwt: Arc<Mutex<Option<CachedJwt>>>,
    /// `Auto` mode: which environment last accepted a given device token.
    env_memory: Arc<Mutex<HashMap<Vec<u8>, ApnsEndpoint>>>,
    retry_delays: Vec<Duration>,
    /// Tests: a local server that stands in for an environment.
    #[cfg(test)]
    test_hosts: Option<(String, String)>,
}

#[derive(Clone)]
struct CachedJwt {
    token: String,
    expires_at: u64,
}

/// JOSE header of the provider token (RFC 7515). Field order is the wire order.
#[derive(Serialize)]
struct JwtHeader<'a> {
    typ: &'static str,
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    iat: u64,
}

/// Refuses a signing key file that the group can write or that anyone
/// outside the group can read or write (`mode & 0o027 != 0`). The expected
/// deployment is 0640, owner root, group of the relay account: the relay has
/// to read the key, so group read is fine, but nobody else may. A file that
/// cannot be inspected passes here; reading it in `ApnsClient::new` then
/// reports the problem and push stays off.
pub fn check_key_file_mode(path: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(path) else { return Ok(()) };
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o027 != 0 {
            return Err(format!(
                "APNs key {} must not be writable by its group or accessible to others (mode {:o}); chmod 0640 (or 0600)",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl ApnsClient {
    pub fn new(cfg: ApnsConfig) -> Result<Self, String> {
        let pem = std::fs::read(&cfg.key_path)
            .map_err(|e| format!("read APNs .p8 at {:?}: {e}", cfg.key_path))?;
        let signing_key = parse_p8(&pem)?;
        let http = reqwest::Client::builder()
            .http2_prior_knowledge()
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| format!("build reqwest http2 client: {e}"))?;
        Ok(Self {
            cfg,
            signing_key: Arc::new(signing_key),
            http,
            cached_jwt: Arc::new(Mutex::new(None)),
            env_memory: Arc::new(Mutex::new(HashMap::new())),
            retry_delays: RETRY_DELAYS.to_vec(),
            #[cfg(test)]
            test_hosts: None,
        })
    }

    /// Tests: a client that speaks plain HTTP to `production` and `sandbox`.
    #[cfg(test)]
    pub fn for_tests(endpoint: ApnsEndpoint, production: String, sandbox: String, retry_delays: Vec<Duration>) -> Self {
        let der = ring::signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref(), &SystemRandom::new()).unwrap();
        ApnsClient {
            cfg: ApnsConfig {
                team_id: "TEAM".into(),
                key_id: "KEY".into(),
                bundle_id: "com.example".into(),
                key_path: PathBuf::new(),
                endpoint,
            },
            signing_key: Arc::new(key),
            http: reqwest::Client::builder().no_proxy().timeout(HTTP_TIMEOUT).build().unwrap(),
            cached_jwt: Arc::new(Mutex::new(None)),
            env_memory: Arc::new(Mutex::new(HashMap::new())),
            retry_delays,
            test_hosts: Some((production, sandbox)),
        }
    }

    fn base_url(&self, env: ApnsEndpoint) -> String {
        #[cfg(test)]
        if let Some((production, sandbox)) = &self.test_hosts {
            return if env == ApnsEndpoint::Sandbox { sandbox.clone() } else { production.clone() };
        }
        env.host().to_string()
    }

    pub fn endpoint(&self) -> ApnsEndpoint {
        self.cfg.endpoint
    }

    /// Sends the canonical "New message" wake-up push. Payload contains
    /// no peer data — see the module docs for why. In `Auto` mode a
    /// `BadDeviceToken` answer from one environment is retried once in
    /// the other, and the environment that worked is remembered. A transient
    /// failure (transport, `429`, `5xx`) is retried up to two times.
    pub async fn send_wakeup(&self, device_token: &[u8]) -> ApnsOutcome {
        let remembered = self.env_memory.lock().await.get(device_token).copied();
        let order = try_order(self.cfg.endpoint, remembered);
        let mut wrong_environment = 0;
        for &env in &order {
            match self.send_with_retries(env, device_token).await {
                Ok(()) => {
                    if self.cfg.endpoint == ApnsEndpoint::Auto && remembered != Some(env) {
                        let mut mem = self.env_memory.lock().await;
                        if mem.len() >= ENV_MEMORY_CAP {
                            mem.clear();
                        }
                        mem.insert(device_token.to_vec(), env);
                    }
                    return ApnsOutcome::Delivered;
                }
                Err(r) if is_wrong_environment(r.status, &r.reason) => wrong_environment += 1,
                Err(r) => {
                    let what = format!("apns rejected ({}) by {env:?}: {}", r.status, r.reason);
                    return match r.status {
                        410 => ApnsOutcome::Gone,
                        401 | 403 => ApnsOutcome::AuthRejected(r.reason),
                        _ => ApnsOutcome::Failed(what),
                    };
                }
            }
        }
        // A relay set to one environment cannot tell a dead token from one of
        // the other environment, so only two answers end a registration.
        if wrong_environment == order.len() && order.len() == 2 {
            ApnsOutcome::Gone
        } else {
            ApnsOutcome::Failed("apns rejected: BadDeviceToken".to_string())
        }
    }

    async fn send_with_retries(&self, env: ApnsEndpoint, device_token: &[u8]) -> Result<(), Rejection> {
        let mut delays = self.retry_delays.iter();
        loop {
            let Err(rejection) = self.send_wakeup_to(env, device_token).await else { return Ok(()) };
            if !rejection.is_transient() {
                return Err(rejection);
            }
            let Some(&delay) = delays.next() else { return Err(rejection) };
            let asked = rejection.retry_after.map_or(Duration::ZERO, |d| d.min(RETRY_AFTER_MAX));
            tokio::time::sleep(delay.max(asked)).await;
        }
    }

    /// One wake-up request to one environment.
    async fn send_wakeup_to(&self, env: ApnsEndpoint, device_token: &[u8]) -> Result<(), Rejection> {
        let jwt = self.current_jwt().await.map_err(Rejection::transport)?;
        let token_hex = hex_encode(device_token);
        let url = format!("{}/3/device/{token_hex}", self.base_url(env));
        let body = wakeup_body();
        let mut req = self
            .http
            .post(&url)
            .header("apns-topic", &self.cfg.bundle_id)
            .header("authorization", format!("bearer {jwt}"));
        // Fold in the wake-up headers (push-type, F-PUSH-02 expiration,
        // F-PUSH-03 collapse-id) from the shared builder so the
        // production path and the pinned test agree by construction.
        for (name, value) in wakeup_headers(unix_now()) {
            req = req.header(name, value);
        }
        let resp = req
            .json(&body)
            .send()
            .await
            // The URL holds the device token and must not reach a log.
            .map_err(|e| Rejection::transport(format!("apns post: {}", e.without_url())))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok())
            .map(Duration::from_secs);
        let reason = reason_of(&resp.text().await.unwrap_or_default());
        Err(Rejection { status: status.as_u16(), reason, retry_after })
    }

    async fn current_jwt(&self) -> Result<String, String> {
        let now = unix_now();
        {
            let cache = self.cached_jwt.lock().await;
            if let Some(c) = cache.as_ref() {
                // `>=` not `>` — strict comparison races on the boundary
                // second. A stale JWT means a 401 from APNs and an
                // extra round-trip; the keepalive margin is cheap.
                if c.expires_at >= now + 60 {
                    return Ok(c.token.clone());
                }
            }
        }
        let claims = Claims {
            iss: self.cfg.team_id.clone(),
            iat: now,
        };
        let token = sign_es256(&self.signing_key, &self.cfg.key_id, &claims)?;
        let cached = CachedJwt {
            token: token.clone(),
            expires_at: now + JWT_TTL_SECS,
        };
        *self.cached_jwt.lock().await = Some(cached);
        Ok(token)
    }
}

/// Reads the Apple `.p8` file: an EC P-256 private key as PKCS#8 PEM.
fn parse_p8(pem: &[u8]) -> Result<EcdsaKeyPair, String> {
    const WHAT: &str = "parse APNs .p8 (must be EC PKCS#8 PEM)";
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|e| format!("{WHAT}: {e}"))?;
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        der.secret_pkcs8_der(),
        &SystemRandom::new(),
    )
    .map_err(|e| format!("{WHAT}: {e}"))
}

/// Compact ES256 JWT (RFC 7515 / 7518): the only token operation the relay
/// needs. It never parses or verifies a JWT.
fn sign_es256(key: &EcdsaKeyPair, key_id: &str, claims: &Claims) -> Result<String, String> {
    let part = |json: serde_json::Result<Vec<u8>>| {
        json.map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
            .map_err(|e| format!("encode apns jwt: {e}"))
    };
    let header = JwtHeader {
        typ: "JWT",
        alg: "ES256",
        kid: key_id,
    };
    let message = format!(
        "{}.{}",
        part(serde_json::to_vec(&header))?,
        part(serde_json::to_vec(claims))?
    );
    let signature = key
        .sign(&SystemRandom::new(), message.as_bytes())
        .map_err(|e| format!("sign apns jwt: {e}"))?;
    Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn key_file_mode_check_accepts_only_private_or_group_readable_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("AuthKey_TEST.p8");
        std::fs::write(&f, b"not a key").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o640, true),
            (0o440, true),
            (0o400, true),
            (0o644, false),
            (0o660, false),
            (0o602, false),
            (0o604, false),
            (0o664, false),
        ] {
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            let r = check_key_file_mode(&f);
            assert_eq!(r.is_ok(), ok, "mode {mode:o}: {r:?}");
        }
        // A missing file is not a mode problem: reading it reports that.
        assert!(check_key_file_mode(&dir.path().join("absent.p8")).is_ok());
    }

    /// A throwaway key generated in the test, wrapped as PEM like Apple's `.p8`.
    fn test_key_pem() -> String {
        let der =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n"),
            label = "PRIVATE KEY"
        )
    }

    #[test]
    fn provider_token_is_a_verifiable_es256_jwt() {
        use ring::signature::{KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};

        let key = parse_p8(test_key_pem().as_bytes()).unwrap();
        let claims = Claims {
            iss: "TEAMID1234".into(),
            iat: 1_700_000_000,
        };
        let token = sign_es256(&key, "KEYID12345", &claims).unwrap();

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let decode = |p: &str| URL_SAFE_NO_PAD.decode(p).unwrap();
        assert_eq!(
            decode(parts[0]),
            br#"{"typ":"JWT","alg":"ES256","kid":"KEYID12345"}"#
        );
        assert_eq!(
            decode(parts[1]),
            br#"{"iss":"TEAMID1234","iat":1700000000}"#
        );
        let signature = decode(parts[2]);
        assert_eq!(signature.len(), 64);
        let message = format!("{}.{}", parts[0], parts[1]);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key.public_key().as_ref())
            .verify(message.as_bytes(), &signature)
            .unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_p8_key_is_refused() {
        assert!(parse_p8(b"not a key").is_err());
        assert!(parse_p8(b"").is_err());
    }

    #[test]
    fn auto_mode_tries_production_first_then_sandbox() {
        use ApnsEndpoint::*;
        assert_eq!(try_order(Auto, None), vec![Production, Sandbox]);
        assert_eq!(try_order(Auto, Some(Production)), vec![Production, Sandbox]);
        assert_eq!(try_order(Auto, Some(Sandbox)), vec![Sandbox, Production]);
        // Fixed modes never fall back: an explicit choice stays explicit.
        assert_eq!(try_order(Production, Some(Sandbox)), vec![Production]);
        assert_eq!(try_order(Sandbox, None), vec![Sandbox]);
    }

    #[test]
    fn only_bad_device_token_switches_environment() {
        assert!(is_wrong_environment(400, r#"{"reason":"BadDeviceToken"}"#));
        assert!(!is_wrong_environment(410, r#"{"reason":"Unregistered"}"#));
        assert!(!is_wrong_environment(400, r#"{"reason":"BadCollapseId"}"#));
        assert!(!is_wrong_environment(403, r#"{"reason":"InvalidProviderToken"}"#));
        assert!(!is_wrong_environment(0, "apns post: timeout"));
    }

    #[test]
    fn auto_mode_uses_production_host_by_default() {
        assert_eq!(ApnsEndpoint::Auto.host(), ApnsEndpoint::Production.host());
    }

    #[test]
    fn push_expiration_is_finite_and_bounded() {
        // F-PUSH-02: the wake-up carries a finite `apns-expiration` (now + a
        // few minutes), never "store indefinitely". It must be a small,
        // bounded window so the push cannot outlive the relay's multi-day
        // offline queue (no ghost wake-ups) and saturates instead of
        // overflowing near u64::MAX.
        let now = 1_760_000_000u64;
        assert_eq!(push_expiration_at(now), now + PUSH_EXPIRATION_SECS);
        // Well under a day, hence far under the offline-queue TTL.
        assert!(PUSH_EXPIRATION_SECS < 24 * 60 * 60);
        // No overflow at the u64 ceiling.
        assert_eq!(push_expiration_at(u64::MAX), u64::MAX);
    }

    #[test]
    fn wakeup_payload_is_the_static_content_free_literal() {
        // F-PUSH-03 regression pin: the push payload is one static,
        // content-free literal. No sender, no peer-id, no preview, no
        // badge, no per-message field of any kind — the iOS
        // notification store retains delivered records (and retained
        // even "deleted" ones on pre-CVE-2026-28950-patch builds), so
        // any dynamic field added here becomes a forensic artifact.
        // Whole-value equality means a new field fails this test and
        // forces a conscious threat-model decision.
        let expected: serde_json::Value = serde_json::json!({
            "aps": {
                "alert": "New message",
                "sound": "default",
                "mutable-content": 1
            }
        });
        assert_eq!(wakeup_body(), expected);
        // Belt and braces against a refactor that keeps these three
        // keys but grows the envelope.
        let body = wakeup_body();
        let top = body.as_object().unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top["aps"].as_object().unwrap().len(), 3);
    }

    #[test]
    fn wakeup_headers_carry_collapse_id_and_bounded_expiration() {
        // F-PUSH-02 + F-PUSH-03 regression pin. Whole-value equality on
        // the builder the production path folds into every request: if a
        // refactor drops or mutates the collapse-id or expiration
        // header, this fails. The previous is_empty()/len() check could
        // not catch that — it never touched the header path, so deleting
        // the `.header("apns-collapse-id", …)` call kept the const
        // "used" (no dead-code warning) and left CI green while wake-ups
        // silently reverted to stacking one record per message.
        let now = 1_760_000_000u64;
        assert_eq!(
            wakeup_headers(now),
            [
                ("apns-push-type", "alert".to_string()),
                ("apns-expiration", (now + PUSH_EXPIRATION_SECS).to_string()),
                ("apns-collapse-id", "new-message".to_string()),
            ]
        );
        // The collapse id must be a single static value (no per-peer /
        // per-message correlation handle) and fit APNs' 64-byte cap.
        assert!(COLLAPSE_ID.len() <= 64);
    }
}
