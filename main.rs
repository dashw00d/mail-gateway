use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use lettre::message::header::{ContentType, HeaderName, HeaderValue as LettreHeaderValue};
use lettre::message::{Attachment as LettreAttachment, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::{authentication::Credentials, PoolConfig};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use reqwest::{Client, RequestBuilder};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Notify};
use tracing::{error, info, warn};
use uuid::Uuid;

// ============================================================================
// Config & Helpers
// ============================================================================

#[derive(Debug, Deserialize)]
struct Config {
    bind: Option<String>,
    db_path: Option<String>,
    max_attempts: Option<u32>,
    base_backoff_secs: Option<u64>,
    max_backoff_secs: Option<u64>,
    lock_timeout_secs: Option<u64>,
    poll_interval_ms: Option<u64>,
    apps: Vec<AppConfig>,
    #[serde(default)]
    domain_routes: HashMap<String, DomainRoute>,
    providers: HashMap<String, ProviderConfig>,
}

#[derive(Debug, Deserialize)]
struct AppConfig {
    id: String,
    api_key_sha256: String,
    allowed_from_domains: Vec<String>,
    rate_limit_per_min: Option<u32>,
    default_provider: String,
    fallback_provider: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DomainRoute {
    provider: String,
    fallback: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum ProviderConfig {
    Cloudflare { account_id: String, api_token: String, base_url: Option<String> },
    Resend { api_key: String, base_url: Option<String> },
    Postmark { server_token: String, default_stream: Option<String>, base_url: Option<String> },
    Smtp { host: String, port: Option<u16>, username: Option<String>, password: Option<String>, #[serde(default)] tls: SmtpTls },
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SmtpTls { #[default] StartTls, Implicit, None }

fn resolve_secret(raw: &str) -> Result<String, String> {
    match raw.strip_prefix("env:") {
        Some(var) => std::env::var(var).map_err(|_| format!("missing env var `{var}`")),
        None => Ok(raw.to_string()),
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] { Sha256::digest(input).into() }
fn sha256_hex(input: &[u8]) -> String { hex::encode(sha256_bytes(input)) }
fn unix_now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64 }
fn has_crlf(s: &str) -> bool { s.bytes().any(|b| b == b'\r' || b == b'\n') }

// ============================================================================
// Normalized Message & Provider Layer (MailSender trait)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EmailMessage {
    from: String,
    to: Vec<String>,
    #[serde(default)] reply_to: Option<String>,
    subject: String,
    #[serde(default)] html: Option<String>,
    #[serde(default)] text: Option<String>,
    #[serde(default)] attachments: Vec<Attachment>,
    #[serde(default)] stream: Option<String>,
    #[serde(default)] tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Attachment { filename: String, content_type: String, content_base64: String }

#[derive(Debug)]
enum SendError {
    Transient { reason: String, retry_after: Option<u64> },
    Permanent(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient { reason, .. } => write!(f, "transient: {reason}"),
            Self::Permanent(reason) => write!(f, "permanent: {reason}"),
        }
    }
}

#[async_trait]
trait MailSender: Send + Sync {
    async fn send(&self, msg: &EmailMessage, job_id: &str) -> Result<String, SendError>;
}

fn metadata_headers(msg: &EmailMessage) -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    if let Some(s) = &msg.stream { h.insert("X-Mail-Stream".into(), s.clone()); }
    for (k, v) in &msg.tags { h.insert(format!("X-Tag-{k}"), v.clone()); }
    h
}

async fn post_json(req: RequestBuilder) -> Result<Value, SendError> {
    let net_err = |e: reqwest::Error| SendError::Transient { reason: format!("network: {e}"), retry_after: None };
    let resp = req.send().await.map_err(net_err)?;
    let status = resp.status();
    let retry_after = resp.headers().get("retry-after")
        .and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<u64>().ok());
    let text = resp.text().await.map_err(net_err)?;
    if !status.is_success() {
        let reason = format!("HTTP {}: {}", status.as_u16(), text.chars().take(300).collect::<String>());
        return if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT || status.is_server_error() {
            Err(SendError::Transient { reason, retry_after })
        } else {
            Err(SendError::Permanent(reason))
        };
    }
    serde_json::from_str(&text)
        .map_err(|e| SendError::Transient { reason: format!("invalid JSON response: {e}"), retry_after: None })
}

struct CloudflareSender { client: Client, endpoint: String, token: String }

#[async_trait]
impl MailSender for CloudflareSender {
    async fn send(&self, msg: &EmailMessage, _job_id: &str) -> Result<String, SendError> {
        let mut body = json!({ "from": msg.from, "to": msg.to, "subject": msg.subject });
        if let Some(v) = &msg.reply_to { body["reply_to"] = json!(v); }
        if let Some(v) = &msg.html { body["html"] = json!(v); }
        if let Some(v) = &msg.text { body["text"] = json!(v); }
        let hdrs = metadata_headers(msg);
        if !hdrs.is_empty() { body["headers"] = json!(hdrs); }
        if !msg.attachments.is_empty() {
            body["attachments"] = json!(msg.attachments.iter().map(|a| json!({
                "content": a.content_base64, "filename": a.filename, "type": a.content_type, "disposition": "attachment"
            })).collect::<Vec<_>>());
        }
        let parsed = post_json(self.client.post(&self.endpoint).bearer_auth(&self.token).json(&body)).await?;
        if parsed.get("success").and_then(Value::as_bool) == Some(false) {
            return Err(SendError::Permanent(format!("cloudflare rejected: {parsed}")));
        }
        let res = &parsed["result"];
        let ok_count = res["delivered"].as_array().map_or(0, Vec::len) + res["queued"].as_array().map_or(0, Vec::len);
        if ok_count == 0 && res["permanent_bounces"].as_array().is_some_and(|b| !b.is_empty()) {
            return Err(SendError::Permanent(format!("permanent bounce: {}", res["permanent_bounces"])));
        }
        Ok(res["message_id"].as_str().unwrap_or("cloudflare-accepted").to_string())
    }
}

struct ResendSender { client: Client, endpoint: String, api_key: String }

#[async_trait]
impl MailSender for ResendSender {
    async fn send(&self, msg: &EmailMessage, job_id: &str) -> Result<String, SendError> {
        let mut body = json!({ "from": msg.from, "to": msg.to, "subject": msg.subject });
        if let Some(v) = &msg.reply_to { body["reply_to"] = json!(v); }
        if let Some(v) = &msg.html { body["html"] = json!(v); }
        if let Some(v) = &msg.text { body["text"] = json!(v); }
        if let Some(s) = &msg.stream { body["headers"] = json!({ "X-Mail-Stream": s }); }
        if !msg.tags.is_empty() {
            body["tags"] = json!(msg.tags.iter().map(|(k, v)| json!({ "name": k, "value": v })).collect::<Vec<_>>());
        }
        if !msg.attachments.is_empty() {
            body["attachments"] = json!(msg.attachments.iter().map(|a| json!({
                "filename": a.filename, "content": a.content_base64, "content_type": a.content_type
            })).collect::<Vec<_>>());
        }
        let req = self.client.post(&self.endpoint).bearer_auth(&self.api_key).header("Idempotency-Key", job_id).json(&body);
        let parsed = post_json(req).await?;
        Ok(parsed["id"].as_str().unwrap_or("resend-accepted").to_string())
    }
}

struct PostmarkSender { client: Client, endpoint: String, token: String, default_stream: Option<String> }

#[async_trait]
impl MailSender for PostmarkSender {
    async fn send(&self, msg: &EmailMessage, _job_id: &str) -> Result<String, SendError> {
        let mut body = json!({ "From": msg.from, "To": msg.to.join(", "), "Subject": msg.subject });
        if let Some(v) = &msg.reply_to { body["ReplyTo"] = json!(v); }
        if let Some(v) = &msg.html { body["HtmlBody"] = json!(v); }
        if let Some(v) = &msg.text { body["TextBody"] = json!(v); }
        if let Some(s) = msg.stream.as_ref().or(self.default_stream.as_ref()) { body["MessageStream"] = json!(s); }
        if !msg.tags.is_empty() {
            if let Some(t) = msg.tags.get("tag").or_else(|| msg.tags.values().next()) { body["Tag"] = json!(t); }
            body["Metadata"] = json!(msg.tags);
        }
        if !msg.attachments.is_empty() {
            body["Attachments"] = json!(msg.attachments.iter().map(|a| json!({
                "Name": a.filename, "Content": a.content_base64, "ContentType": a.content_type
            })).collect::<Vec<_>>());
        }
        let req = self.client.post(&self.endpoint)
            .header("X-Postmark-Server-Token", &self.token).header("Accept", "application/json").json(&body);
        let parsed = post_json(req).await?;
        Ok(parsed["MessageID"].as_str().unwrap_or("postmark-accepted").to_string())
    }
}

struct SmtpSender { transport: AsyncSmtpTransport<Tokio1Executor> }

fn build_mime_message(msg: &EmailMessage, msg_id: &str) -> Result<Message, SendError> {
    let from: Mailbox = msg.from.parse().map_err(|e| SendError::Permanent(format!("bad from: {e}")))?;
    let mut builder = Message::builder().from(from).subject(&msg.subject).message_id(Some(msg_id.to_string()));
    for rcpt in &msg.to {
        builder = builder.to(rcpt.parse().map_err(|e| SendError::Permanent(format!("bad to `{rcpt}`: {e}")))?);
    }
    if let Some(rt) = &msg.reply_to {
        builder = builder.reply_to(rt.parse().map_err(|e| SendError::Permanent(format!("bad reply_to: {e}")))?);
    }

    let mut email = match (&msg.text, &msg.html, msg.attachments.is_empty()) {
        (Some(t), None, true) => builder.singlepart(SinglePart::plain(t.clone())),
        (None, Some(h), true) => builder.singlepart(SinglePart::html(h.clone())),
        (Some(t), Some(h), true) => builder.multipart(MultiPart::alternative_plain_html(t.clone(), h.clone())),
        (text, html, false) => {
            let mut mixed = match (text, html) {
                (Some(t), Some(h)) => MultiPart::mixed().multipart(MultiPart::alternative_plain_html(t.clone(), h.clone())),
                (Some(t), None) => MultiPart::mixed().singlepart(SinglePart::plain(t.clone())),
                (None, Some(h)) => MultiPart::mixed().singlepart(SinglePart::html(h.clone())),
                (None, None) => return Err(SendError::Permanent("missing html and text body".into())),
            };
            for att in &msg.attachments {
                let bytes = base64::engine::general_purpose::STANDARD.decode(&att.content_base64)
                    .map_err(|e| SendError::Permanent(format!("bad base64: {e}")))?;
                let ct = ContentType::parse(&att.content_type)
                    .map_err(|e| SendError::Permanent(format!("bad content_type: {e}")))?;
                mixed = mixed.singlepart(LettreAttachment::new(att.filename.clone()).body(bytes, ct));
            }
            builder.multipart(mixed)
        }
        (None, None, _) => return Err(SendError::Permanent("missing html and text body".into())),
    }.map_err(|e| SendError::Permanent(format!("MIME error: {e}")))?;

    for (k, v) in metadata_headers(msg) {
        if let Ok(name) = HeaderName::new_from_ascii(k) {
            email.headers_mut().insert_raw(LettreHeaderValue::new(name, v));
        }
    }
    Ok(email)
}

#[async_trait]
impl MailSender for SmtpSender {
    async fn send(&self, msg: &EmailMessage, _job_id: &str) -> Result<String, SendError> {
        let domain = msg.from.parse::<Mailbox>().map(|m| m.email.domain().to_string()).unwrap_or_else(|_| "localhost".into());
        let msg_id = format!("<{}@{domain}>", Uuid::new_v4());
        let email = build_mime_message(msg, &msg_id)?;
        self.transport.send(email).await.map_err(|e| {
            if e.is_permanent() || e.is_client() {
                SendError::Permanent(format!("SMTP: {e}"))
            } else {
                SendError::Transient { reason: format!("SMTP transient: {e}"), retry_after: None }
            }
        })?;
        Ok(msg_id)
    }
}

fn build_providers(cfg: &Config) -> Result<HashMap<String, Arc<dyn MailSender>>, String> {
    let client = Client::builder().timeout(Duration::from_secs(15)).build().map_err(|e| format!("HTTP client: {e}"))?;
    let mut map: HashMap<String, Arc<dyn MailSender>> = HashMap::new();
    for (name, p) in &cfg.providers {
        let sender: Arc<dyn MailSender> = match p {
            ProviderConfig::Cloudflare { account_id, api_token, base_url } => {
                let base = base_url.as_deref().unwrap_or("https://api.cloudflare.com").trim_end_matches('/');
                Arc::new(CloudflareSender {
                    client: client.clone(),
                    endpoint: format!("{base}/client/v4/accounts/{}/email/sending/send", resolve_secret(account_id)?),
                    token: resolve_secret(api_token)?,
                })
            }
            ProviderConfig::Resend { api_key, base_url } => {
                let base = base_url.as_deref().unwrap_or("https://api.resend.com").trim_end_matches('/');
                Arc::new(ResendSender { client: client.clone(), endpoint: format!("{base}/emails"), api_key: resolve_secret(api_key)? })
            }
            ProviderConfig::Postmark { server_token, default_stream, base_url } => {
                let base = base_url.as_deref().unwrap_or("https://api.postmarkapp.com").trim_end_matches('/');
                Arc::new(PostmarkSender {
                    client: client.clone(), endpoint: format!("{base}/email"),
                    token: resolve_secret(server_token)?, default_stream: default_stream.clone(),
                })
            }
            ProviderConfig::Smtp { host, port, username, password, tls } => {
                let mut b = match tls {
                    SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host).map_err(|e| format!("smtp `{name}`: {e}"))?,
                    SmtpTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(host).map_err(|e| format!("smtp `{name}`: {e}"))?,
                    SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
                };
                if let Some(p) = port { b = b.port(*p); }
                if let (Some(u), Some(pw)) = (username, password) {
                    b = b.credentials(Credentials::new(resolve_secret(u)?, resolve_secret(pw)?));
                }
                Arc::new(SmtpSender { transport: b.timeout(Some(Duration::from_secs(15))).pool_config(PoolConfig::new()).build() })
            }
        };
        map.insert(name.clone(), sender);
    }
    Ok(map)
}

// ============================================================================
// Durable SQLite Outbox
// ============================================================================

#[derive(Clone)]
struct Outbox { conn: Arc<Mutex<Connection>> }

enum EnqueueOutcome { Queued { id: String }, Duplicate { id: String, status: String }, Conflict }

struct OutboxJob {
    id: String,
    provider: String,
    fallback: Option<String>,
    payload_json: String,
    attempts: u32,
}

#[derive(Debug, Default, Serialize)]
struct QueueStats { pending: i64, sending: i64, sent: i64, dead: i64 }

impl Outbox {
    fn open(path: &str) -> Result<Self, rusqlite::Error> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS outbox (
                 id TEXT PRIMARY KEY, app_id TEXT NOT NULL, idempotency_key TEXT NOT NULL,
                 payload_hash TEXT NOT NULL, provider TEXT NOT NULL, fallback TEXT,
                 payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                 attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
                 locked_at INTEGER, last_error TEXT, provider_msg_id TEXT,
                 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                 UNIQUE(app_id, idempotency_key)
             );
             CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox(status, next_attempt_at);",
        )?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> { self.conn.lock().unwrap_or_else(|e| e.into_inner()) }

    fn enqueue(&self, app_id: &str, key: &str, hash: &str, provider: &str, fallback: Option<&str>, payload: &str) -> Result<EnqueueOutcome, rusqlite::Error> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((id, status, existing_hash)) = tx.query_row(
            "SELECT id, status, payload_hash FROM outbox WHERE app_id = ?1 AND idempotency_key = ?2",
            params![app_id, key],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        ).optional()? {
            tx.commit()?;
            return Ok(if existing_hash == hash { EnqueueOutcome::Duplicate { id, status } } else { EnqueueOutcome::Conflict });
        }
        let (id, now) = (Uuid::new_v4().to_string(), unix_now());
        tx.execute(
            "INSERT INTO outbox (id, app_id, idempotency_key, payload_hash, provider, fallback, payload_json, next_attempt_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?8)",
            params![id, app_id, key, hash, provider, fallback, payload, now],
        )?;
        tx.commit()?;
        Ok(EnqueueOutcome::Queued { id })
    }

    fn claim_next(&self, now: i64, stale_before: i64) -> Result<Option<OutboxJob>, rusqlite::Error> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let job = tx.query_row(
            "SELECT id, provider, fallback, payload_json, attempts FROM outbox
             WHERE (status = 'pending' AND next_attempt_at <= ?1) OR (status = 'sending' AND locked_at <= ?2)
             ORDER BY next_attempt_at ASC, rowid ASC LIMIT 1",
            params![now, stale_before],
            |r| Ok(OutboxJob { id: r.get(0)?, provider: r.get(1)?, fallback: r.get(2)?, payload_json: r.get(3)?, attempts: r.get::<_, u32>(4)? + 1 }),
        ).optional()?;
        if let Some(ref j) = job {
            tx.execute("UPDATE outbox SET status = 'sending', locked_at = ?1, attempts = ?2, updated_at = ?1 WHERE id = ?3", params![now, j.attempts, j.id])?;
        }
        tx.commit()?;
        Ok(job)
    }

    fn mark_sent(&self, id: &str, provider: &str, msg_id: &str) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE outbox SET status = 'sent', provider = ?1, locked_at = NULL, last_error = NULL, provider_msg_id = ?2, updated_at = ?3 WHERE id = ?4",
            params![provider, msg_id, unix_now(), id],
        )?;
        Ok(())
    }

    fn mark_retry(&self, id: &str, next_at: i64, err: &str) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE outbox SET status = 'pending', locked_at = NULL, next_attempt_at = ?1, last_error = ?2, updated_at = ?3 WHERE id = ?4",
            params![next_at, err, unix_now(), id],
        )?;
        Ok(())
    }

    fn mark_dead(&self, id: &str, err: &str) -> Result<(), rusqlite::Error> {
        self.lock().execute(
            "UPDATE outbox SET status = 'dead', locked_at = NULL, last_error = ?1, updated_at = ?2 WHERE id = ?3",
            params![err, unix_now(), id],
        )?;
        Ok(())
    }

    fn stats(&self) -> Result<QueueStats, rusqlite::Error> {
        let conn = self.lock();
        let mut s = QueueStats::default();
        let mut stmt = conn.prepare("SELECT status, COUNT(*) FROM outbox GROUP BY status")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
            match row? {
                (k, n) if k == "pending" => s.pending = n,
                (k, n) if k == "sending" => s.sending = n,
                (k, n) if k == "sent" => s.sent = n,
                (k, n) if k == "dead" => s.dead = n,
                _ => {}
            }
        }
        Ok(s)
    }
}

// ============================================================================
// State, Auth Middleware, Validation & HTTP Layer (Axum)
// ============================================================================

struct AppAuth {
    id: String,
    key_hash: [u8; 32],
    allowed_from_domains: Vec<String>,
    rate_limit_per_min: u32,
    default_provider: String,
    fallback_provider: Option<String>,
}

struct AppState {
    apps: Vec<Arc<AppAuth>>,
    domain_routes: HashMap<String, DomainRoute>,
    providers: HashMap<String, Arc<dyn MailSender>>,
    outbox: Outbox,
    notify: Notify,
    rate_limits: Mutex<HashMap<String, (Instant, u32)>>,
    max_attempts: u32,
    base_backoff_secs: u64,
    max_backoff_secs: u64,
    lock_timeout_secs: i64,
    poll_interval: Duration,
}

impl AppState {
    fn from_config(cfg: Config) -> Result<Arc<Self>, String> {
        let providers = build_providers(&cfg)?;
        let mut apps = Vec::with_capacity(cfg.apps.len());
        for a in cfg.apps {
            let bytes = hex::decode(resolve_secret(&a.api_key_sha256)?.trim())
                .map_err(|e| format!("app `{}` invalid api_key_sha256: {e}", a.id))?;
            let key_hash: [u8; 32] = bytes.try_into().map_err(|_| format!("app `{}` key hash must be 64 hex chars", a.id))?;
            if !providers.contains_key(&a.default_provider) {
                return Err(format!("app `{}` unknown default_provider `{}`", a.id, a.default_provider));
            }
            if let Some(fb) = &a.fallback_provider && !providers.contains_key(fb) {
                return Err(format!("app `{}` unknown fallback_provider `{fb}`", a.id));
            }
            apps.push(Arc::new(AppAuth {
                id: a.id, key_hash,
                allowed_from_domains: a.allowed_from_domains.into_iter().map(|d| d.to_ascii_lowercase()).collect(),
                rate_limit_per_min: a.rate_limit_per_min.unwrap_or(60),
                default_provider: a.default_provider, fallback_provider: a.fallback_provider,
            }));
        }
        let mut domain_routes = HashMap::new();
        for (domain, route) in cfg.domain_routes {
            if !providers.contains_key(&route.provider) { return Err(format!("domain_route `{domain}` unknown provider")); }
            if let Some(fb) = &route.fallback && !providers.contains_key(fb) { return Err(format!("domain_route `{domain}` unknown fallback")); }
            domain_routes.insert(domain.to_ascii_lowercase(), route);
        }
        let outbox = Outbox::open(cfg.db_path.as_deref().unwrap_or("mail-gateway.db")).map_err(|e| format!("SQLite: {e}"))?;
        Ok(Arc::new(Self {
            apps, domain_routes, providers, outbox, notify: Notify::new(),
            rate_limits: Mutex::new(HashMap::new()),
            max_attempts: cfg.max_attempts.unwrap_or(8).max(1),
            base_backoff_secs: cfg.base_backoff_secs.unwrap_or(5).max(1),
            max_backoff_secs: cfg.max_backoff_secs.unwrap_or(3600).max(1),
            lock_timeout_secs: cfg.lock_timeout_secs.unwrap_or(120) as i64,
            poll_interval: Duration::from_millis(cfg.poll_interval_ms.unwrap_or(1000).max(50)),
        }))
    }

    fn check_rate_limit(&self, app: &AppAuth) -> Result<(), u64> {
        let mut buckets = self.rate_limits.lock().unwrap_or_else(|e| e.into_inner());
        let (now, window) = (Instant::now(), Duration::from_secs(60));
        let entry = buckets.entry(app.id.clone()).or_insert((now, 0));
        if now.duration_since(entry.0) >= window { *entry = (now, 1); return Ok(()); }
        if entry.1 >= app.rate_limit_per_min {
            return Err(window.saturating_sub(now.duration_since(entry.0)).as_secs().max(1));
        }
        entry.1 += 1;
        Ok(())
    }
}

fn json_err(status: StatusCode, msg: &str) -> Response { (status, Json(json!({ "error": msg }))).into_response() }

async fn auth_middleware(State(state): State<Arc<AppState>>, mut req: Request<axum::body::Body>, next: Next) -> Response {
    let Some(token) = req.headers().get("authorization").and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ")).map(str::trim).filter(|s| !s.is_empty())
    else { return json_err(StatusCode::UNAUTHORIZED, "missing bearer token"); };

    let digest = sha256_bytes(token.as_bytes());
    let mut matched = None;
    for app in &state.apps {
        if bool::from(app.key_hash.ct_eq(&digest)) { matched = Some(Arc::clone(app)); }
    }
    let Some(app) = matched else { return json_err(StatusCode::UNAUTHORIZED, "invalid bearer token"); };

    if let Err(retry_after) = state.check_rate_limit(&app) {
        let mut resp = json_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) { resp.headers_mut().insert("retry-after", v); }
        return resp;
    }
    req.extensions_mut().insert(app);
    next.run(req).await
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Response {
    let outbox = state.outbox.clone();
    match tokio::task::spawn_blocking(move || outbox.stats()).await {
        Ok(Ok(queue)) => (StatusCode::OK, Json(json!({ "status": "ok", "queue": queue }))).into_response(),
        _ => json_err(StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

fn validate_message(msg: &EmailMessage, app: &AppAuth) -> Result<String, (StatusCode, String)> {
    let from: Mailbox = msg.from.parse().map_err(|_| (StatusCode::BAD_REQUEST, "invalid `from` address".into()))?;
    let from_domain = from.email.domain().to_ascii_lowercase();
    if !app.allowed_from_domains.iter().any(|d| d == &from_domain) {
        return Err((StatusCode::FORBIDDEN, format!("sender domain `{from_domain}` is not allowed")));
    }
    if msg.to.is_empty() || msg.to.iter().any(|r| r.parse::<Mailbox>().is_err()) {
        return Err((StatusCode::BAD_REQUEST, "`to` must contain valid email addresses".into()));
    }
    if msg.reply_to.as_ref().is_some_and(|rt| rt.parse::<Mailbox>().is_err()) {
        return Err((StatusCode::BAD_REQUEST, "invalid `reply_to` address".into()));
    }
    if msg.subject.trim().is_empty() || has_crlf(&msg.subject) {
        return Err((StatusCode::BAD_REQUEST, "`subject` must be non-empty single-line text".into()));
    }
    if msg.html.is_none() && msg.text.is_none() {
        return Err((StatusCode::BAD_REQUEST, "either `html` or `text` body is required".into()));
    }
    if msg.stream.as_ref().is_some_and(|s| s.trim().is_empty() || has_crlf(s)) {
        return Err((StatusCode::BAD_REQUEST, "invalid `stream` value".into()));
    }
    for (k, v) in &msg.tags {
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') || has_crlf(v) {
            return Err((StatusCode::BAD_REQUEST, format!("invalid tag `{k}`")));
        }
    }
    for att in &msg.attachments {
        if att.filename.trim().is_empty() || has_crlf(&att.filename) || ContentType::parse(&att.content_type).is_err()
            || base64::engine::general_purpose::STANDARD.decode(&att.content_base64).is_err()
        {
            return Err((StatusCode::BAD_REQUEST, format!("invalid attachment `{}`", att.filename)));
        }
    }
    Ok(from_domain)
}

async fn send_handler(
    State(state): State<Arc<AppState>>,
    Extension(app): Extension<Arc<AppAuth>>,
    headers: HeaderMap,
    Json(msg): Json<EmailMessage>,
) -> Response {
    let Some(key) = headers.get("idempotency-key").and_then(|v| v.to_str().ok()).map(str::trim)
        .filter(|k| !k.is_empty() && k.len() <= 256).map(str::to_string)
    else { return json_err(StatusCode::BAD_REQUEST, "missing or invalid Idempotency-Key header"); };

    let from_domain = match validate_message(&msg, &app) {
        Ok(d) => d,
        Err((status, e)) => return json_err(status, &e),
    };
    let (provider, fallback) = match state.domain_routes.get(&from_domain) {
        Some(r) => (r.provider.clone(), r.fallback.clone()),
        None => (app.default_provider.clone(), app.fallback_provider.clone()),
    };
    let payload_json = match serde_json::to_string(&msg) {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, &format!("serialization error: {e}")),
    };
    let payload_hash = sha256_hex(payload_json.as_bytes());
    let (outbox, app_id) = (state.outbox.clone(), app.id.clone());

    match tokio::task::spawn_blocking(move || outbox.enqueue(&app_id, &key, &payload_hash, &provider, fallback.as_deref(), &payload_json)).await {
        Ok(Ok(EnqueueOutcome::Queued { id })) => {
            state.notify.notify_one();
            (StatusCode::ACCEPTED, Json(json!({ "id": id, "status": "pending", "deduplicated": false }))).into_response()
        }
        Ok(Ok(EnqueueOutcome::Duplicate { id, status })) => {
            (StatusCode::ACCEPTED, Json(json!({ "id": id, "status": status, "deduplicated": true }))).into_response()
        }
        Ok(Ok(EnqueueOutcome::Conflict)) => json_err(StatusCode::CONFLICT, "idempotency key reused with a different payload"),
        _ => json_err(StatusCode::INTERNAL_SERVER_ERROR, "failed to persist message"),
    }
}

fn router(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/send", post(send_handler))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), auth_middleware));
    Router::new()
        .route("/health", get(health_handler))
        .merge(protected)
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(state)
}

// ============================================================================
// Background Outbox Worker & Entrypoint
// ============================================================================

async fn deliver_job(state: &AppState, job: &OutboxJob) -> Result<(String, String), SendError> {
    let msg: EmailMessage = serde_json::from_str(&job.payload_json)
        .map_err(|e| SendError::Permanent(format!("corrupt payload JSON: {e}")))?;
    let primary = state.providers.get(&job.provider)
        .ok_or_else(|| SendError::Permanent(format!("missing provider `{}`", job.provider)))?;

    match primary.send(&msg, &job.id).await {
        Ok(msg_id) => Ok((job.provider.clone(), msg_id)),
        Err(SendError::Transient { reason, retry_after }) => {
            if let Some(fb_name) = &job.fallback && fb_name != &job.provider && let Some(fb) = state.providers.get(fb_name) {
                warn!(job_id = %job.id, primary = %job.provider, fallback = %fb_name, error = %reason, "primary failed transiently, trying fallback");
                return match fb.send(&msg, &job.id).await {
                    Ok(msg_id) => Ok((fb_name.clone(), msg_id)),
                    Err(fb_err) => Err(SendError::Transient {
                        reason: format!("primary({}): {reason}; fallback({fb_name}): {fb_err}", job.provider),
                        retry_after,
                    }),
                };
            }
            Err(SendError::Transient { reason, retry_after })
        }
        Err(perm) => Err(perm),
    }
}

fn backoff_secs(state: &AppState, attempts: u32, retry_after: Option<u64>, job_id: &str) -> i64 {
    let exp = state.base_backoff_secs.saturating_mul(1u64 << attempts.saturating_sub(1).min(16)).min(state.max_backoff_secs);
    let base = retry_after.unwrap_or(0).max(exp);
    let jitter_cap = (base / 5).min(10);
    let jitter = if jitter_cap > 0 {
        (job_id.bytes().fold(0u64, |acc, b| acc.wrapping_add(b as u64)) + attempts as u64) % (jitter_cap + 1)
    } else { 0 };
    (base + jitter) as i64
}

async fn process_one(state: &Arc<AppState>) -> bool {
    let (now, stale_before, outbox) = (unix_now(), unix_now() - state.lock_timeout_secs, state.outbox.clone());
    let job = match tokio::task::spawn_blocking(move || outbox.claim_next(now, stale_before)).await {
        Ok(Ok(Some(j))) => j,
        Ok(Ok(None)) => return false,
        Ok(Err(e)) => { error!(error = %e, "outbox claim failed"); return false; }
        Err(e) => { error!(error = %e, "outbox task panicked"); return false; }
    };

    let (outbox, id) = (state.outbox.clone(), job.id.clone());
    match deliver_job(state, &job).await {
        Ok((provider, msg_id)) => {
            info!(job_id = %job.id, provider = %provider, provider_msg_id = %msg_id, "delivered");
            let _ = tokio::task::spawn_blocking(move || outbox.mark_sent(&id, &provider, &msg_id)).await;
        }
        Err(SendError::Permanent(err)) => {
            warn!(job_id = %job.id, error = %err, "permanent failure, dead-lettering");
            let _ = tokio::task::spawn_blocking(move || outbox.mark_dead(&id, &err)).await;
        }
        Err(SendError::Transient { reason, retry_after: _ }) if job.attempts >= state.max_attempts => {
            let err = format!("max attempts ({}) exhausted: {reason}", state.max_attempts);
            warn!(job_id = %job.id, error = %err, "dead-lettering after max attempts");
            let _ = tokio::task::spawn_blocking(move || outbox.mark_dead(&id, &err)).await;
        }
        Err(SendError::Transient { reason, retry_after }) => {
            let delay = backoff_secs(state, job.attempts, retry_after, &job.id);
            let next_at = unix_now() + delay;
            warn!(job_id = %job.id, attempt = job.attempts, retry_in_secs = delay, error = %reason, "retrying");
            let _ = tokio::task::spawn_blocking(move || outbox.mark_retry(&id, next_at, &reason)).await;
        }
    }
    true
}

async fn run_worker(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) {
    loop {
        while !*shutdown.borrow() && process_one(&state).await {}
        if *shutdown.borrow() { break; }
        tokio::select! {
            _ = state.notify.notified() => {}
            _ = tokio::time::sleep(state.poll_interval) => {}
            _ = shutdown.changed() => break,
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async { let _ = tokio::signal::ctrl_c().await; };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) { sig.recv().await; }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--hash-key") {
        let secret = args.get(2).ok_or("usage: mail-gateway --hash-key <token>")?;
        println!("{}", sha256_hex(secret.as_bytes()));
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg_path = args.get(1).cloned().or_else(|| std::env::var("MAIL_GATEWAY_CONFIG").ok()).unwrap_or_else(|| "config.toml".into());
    let cfg: Config = toml::from_str(&std::fs::read_to_string(&cfg_path)?)?;
    let bind = cfg.bind.clone().unwrap_or_else(|| "127.0.0.1:8080".into());
    let state = AppState::from_config(cfg)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker = tokio::spawn(run_worker(Arc::clone(&state), shutdown_rx));
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    info!(bind = %bind, "mail-gateway listening");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async move { shutdown_signal().await; let _ = shutdown_tx.send(true); })
        .await?;
    let _ = worker.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    async fn spawn_mock_server(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        format!("http://{addr}")
    }

    fn test_state(providers: HashMap<String, ProviderConfig>, domain_routes: HashMap<String, DomainRoute>, rate_limit: u32, max_attempts: u32) -> Arc<AppState> {
        let cfg = Config {
            bind: None,
            db_path: Some(":memory:".into()),
            max_attempts: Some(max_attempts),
            base_backoff_secs: Some(1),
            max_backoff_secs: Some(60),
            lock_timeout_secs: Some(10),
            poll_interval_ms: Some(50),
            apps: vec![
                AppConfig {
                    id: "app_a".into(),
                    api_key_sha256: sha256_hex(b"secret-a"),
                    allowed_from_domains: vec!["example.com".into(), "alerts.example.com".into()],
                    rate_limit_per_min: Some(rate_limit),
                    default_provider: "primary".into(),
                    fallback_provider: providers.contains_key("fallback").then(|| "fallback".into()),
                },
                AppConfig {
                    id: "app_b".into(),
                    api_key_sha256: sha256_hex(b"secret-b"),
                    allowed_from_domains: vec!["example.com".into()],
                    rate_limit_per_min: Some(rate_limit),
                    default_provider: "primary".into(),
                    fallback_provider: None,
                },
            ],
            domain_routes,
            providers,
        };
        AppState::from_config(cfg).unwrap()
    }

    fn sample_payload(from: &str) -> Value {
        json!({
            "from": from,
            "to": ["user@dest.test"],
            "reply_to": "reply@example.com",
            "subject": "Hello",
            "text": "Plain body",
            "html": "<p>HTML body</p>",
            "stream": "transactional",
            "tags": { "env": "test" },
            "attachments": [{
                "filename": "note.txt",
                "content_type": "text/plain",
                "content_base64": "aGVsbG8="
            }]
        })
    }

    async fn send_req(app: &Router, token: Option<&str>, key: Option<&str>, body: Value) -> (StatusCode, Value) {
        let mut req = Request::builder().method("POST").uri("/send").header("content-type", "application/json");
        if let Some(t) = token { req = req.header("authorization", format!("Bearer {t}")); }
        if let Some(k) = key { req = req.header("idempotency-key", k); }
        let resp = app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn row_status(state: &AppState, id: &str) -> (String, String, Option<String>, Option<String>, u32) {
        state.outbox.lock().query_row(
            "SELECT status, provider, provider_msg_id, last_error, attempts FROM outbox WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        ).unwrap()
    }

    #[tokio::test]
    async fn auth_validation_idempotency_and_rate_limit() {
        let mut providers = HashMap::new();
        providers.insert("primary".into(), ProviderConfig::Resend { api_key: "re_test".into(), base_url: Some("http://127.0.0.1:1".into()) });
        let state = test_state(providers, HashMap::new(), 4, 3);
        let app = router(Arc::clone(&state));

        // Health works without auth
        let h = app.clone().oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(h.status(), StatusCode::OK);

        // Missing & bad bearer tokens
        assert_eq!(send_req(&app, None, Some("k1"), sample_payload("hi@example.com")).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(send_req(&app, Some("wrong"), Some("k1"), sample_payload("hi@example.com")).await.0, StatusCode::UNAUTHORIZED);

        // Disallowed from domain -> 403
        assert_eq!(send_req(&app, Some("secret-a"), Some("k1"), sample_payload("Sender <a@evil.com>")).await.0, StatusCode::FORBIDDEN);

        // Missing Idempotency-Key & header injection -> 400
        assert_eq!(send_req(&app, Some("secret-a"), None, sample_payload("hi@example.com")).await.0, StatusCode::BAD_REQUEST);
        let mut injected = sample_payload("hi@example.com");
        injected["subject"] = json!("Hi\r\nBcc: evil@attacker.test");
        assert_eq!(send_req(&app, Some("secret-a"), Some("k2"), injected).await.0, StatusCode::BAD_REQUEST);

        // 4th request for app_a succeeds (accepted), 5th hits rate limit (429)
        let (st, body1) = send_req(&app, Some("secret-a"), Some("dup-key"), sample_payload("hi@example.com")).await;
        assert_eq!(st, StatusCode::ACCEPTED);
        assert_eq!(body1["deduplicated"], false);
        assert_eq!(send_req(&app, Some("secret-a"), Some("k-rl"), sample_payload("hi@example.com")).await.0, StatusCode::TOO_MANY_REQUESTS);

        // app_b has its own rate-limit bucket and idempotency namespace
        let (st_b, body_b) = send_req(&app, Some("secret-b"), Some("dup-key"), sample_payload("hi@example.com")).await;
        assert_eq!(st_b, StatusCode::ACCEPTED);
        assert_ne!(body1["id"], body_b["id"]);

        // Same app_b + same key + same payload -> deduplicated 202; different payload -> 409
        let (st_dup, body_dup) = send_req(&app, Some("secret-b"), Some("dup-key"), sample_payload("hi@example.com")).await;
        assert_eq!(st_dup, StatusCode::ACCEPTED);
        assert_eq!(body_dup["id"], body_b["id"]);
        assert_eq!(body_dup["deduplicated"], true);

        let mut modified = sample_payload("hi@example.com");
        modified["subject"] = json!("Different subject");
        assert_eq!(send_req(&app, Some("secret-b"), Some("dup-key"), modified).await.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn cloudflare_resend_postmark_routing_and_fallback() {
        let cf_seen = Arc::new(Mutex::new(Value::Null));
        let cf_seen_c = Arc::clone(&cf_seen);
        let cf_url = spawn_mock_server(Router::new().route(
            "/client/v4/accounts/acct123/email/sending/send",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let seen = Arc::clone(&cf_seen_c);
                async move {
                    assert_eq!(headers.get("authorization").unwrap(), "Bearer cf_tok");
                    *seen.lock().unwrap() = body;
                    (StatusCode::OK, Json(json!({
                        "success": true,
                        "result": { "message_id": "<cf-1@example.com>", "delivered": ["user@dest.test"], "queued": [], "permanent_bounces": [] }
                    })))
                }
            }),
        )).await;

        let pm_url = spawn_mock_server(Router::new().route(
            "/email",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(headers.get("x-postmark-server-token").unwrap(), "pm_tok");
                assert_eq!(body["MessageStream"], "transactional");
                assert_eq!(body["ReplyTo"], "reply@example.com");
                (StatusCode::OK, Json(json!({ "MessageID": "pm-uuid-1" })))
            }),
        )).await;

        let rs_calls = Arc::new(AtomicUsize::new(0));
        let rs_calls_c = Arc::clone(&rs_calls);
        let rs_url = spawn_mock_server(Router::new().route(
            "/emails",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let calls = Arc::clone(&rs_calls_c);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    assert!(headers.get("idempotency-key").is_some());
                    assert_eq!(body["tags"][0]["name"], "env");
                    (StatusCode::OK, Json(json!({ "id": "re-uuid-1" })))
                }
            }),
        )).await;

        let fail_url = spawn_mock_server(Router::new().route(
            "/emails",
            post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "upstream down") }),
        )).await;

        let mut providers = HashMap::new();
        providers.insert("primary".into(), ProviderConfig::Cloudflare { account_id: "acct123".into(), api_token: "cf_tok".into(), base_url: Some(cf_url) });
        providers.insert("postmark".into(), ProviderConfig::Postmark { server_token: "pm_tok".into(), default_stream: Some("outbound".into()), base_url: Some(pm_url) });
        providers.insert("flaky".into(), ProviderConfig::Resend { api_key: "re_bad".into(), base_url: Some(fail_url) });
        providers.insert("fallback".into(), ProviderConfig::Resend { api_key: "re_ok".into(), base_url: Some(rs_url) });

        let mut routes = HashMap::new();
        routes.insert("alerts.example.com".into(), DomainRoute { provider: "postmark".into(), fallback: None });

        let state = test_state(providers, routes, 100, 3);
        let app = router(Arc::clone(&state));

        // 1) Cloudflare primary delivery
        let (_, b1) = send_req(&app, Some("secret-a"), Some("k-cf"), sample_payload("hi@example.com")).await;
        assert!(process_one(&state).await);
        let (st, prov, mid, _, _) = row_status(&state, b1["id"].as_str().unwrap());
        assert_eq!((st.as_str(), prov.as_str(), mid.as_deref()), ("sent", "primary", Some("<cf-1@example.com>")));
        assert_eq!(cf_seen.lock().unwrap()["reply_to"], "reply@example.com");
        assert_eq!(cf_seen.lock().unwrap()["attachments"][0]["disposition"], "attachment");

        // 2) Domain override routes alerts.example.com to Postmark
        let (_, b2) = send_req(&app, Some("secret-a"), Some("k-pm"), sample_payload("ops@alerts.example.com")).await;
        assert!(process_one(&state).await);
        let (st, prov, mid, _, _) = row_status(&state, b2["id"].as_str().unwrap());
        assert_eq!((st.as_str(), prov.as_str(), mid.as_deref()), ("sent", "postmark", Some("pm-uuid-1")));

        // 3) Transient 503 on flaky primary falls back immediately to Resend
        let payload_json = serde_json::to_string(&serde_json::from_value::<EmailMessage>(sample_payload("hi@example.com")).unwrap()).unwrap();
        let EnqueueOutcome::Queued { id: fb_id } = state.outbox.enqueue("app_a", "k-fb", "h", "flaky", Some("fallback"), &payload_json).unwrap() else { panic!() };
        assert!(process_one(&state).await);
        let (st, prov, mid, _, _) = row_status(&state, &fb_id);
        assert_eq!((st.as_str(), prov.as_str(), mid.as_deref()), ("sent", "fallback", Some("re-uuid-1")));
        assert_eq!(rs_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retries_dead_letter_crash_recovery_and_smtp_mime() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_c = Arc::clone(&attempts);
        let transient_then_ok = spawn_mock_server(Router::new().route(
            "/emails",
            post(move || {
                let n = attempts_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        (StatusCode::TOO_MANY_REQUESTS, [("retry-after", "2")], "slow down").into_response()
                    } else {
                        (StatusCode::OK, Json(json!({ "id": "recovered-id" }))).into_response()
                    }
                }
            }),
        )).await;

        let perm_fail = spawn_mock_server(Router::new().route(
            "/emails",
            post(|| async { (StatusCode::UNPROCESSABLE_ENTITY, "invalid recipient") }),
        )).await;

        let mut providers = HashMap::new();
        providers.insert("primary".into(), ProviderConfig::Resend { api_key: "k".into(), base_url: Some(transient_then_ok) });
        providers.insert("bad".into(), ProviderConfig::Resend { api_key: "k".into(), base_url: Some(perm_fail) });

        let state = test_state(providers, HashMap::new(), 100, 3);
        let msg: EmailMessage = serde_json::from_value(sample_payload("hi@example.com")).unwrap();
        let raw = serde_json::to_string(&msg).unwrap();

        // Transient 429 schedules retry; once due, recovers cleanly
        let EnqueueOutcome::Queued { id } = state.outbox.enqueue("app_a", "k-retry", "h1", "primary", None, &raw).unwrap() else { panic!() };
        assert!(process_one(&state).await);
        let (st, _, _, err, att) = row_status(&state, &id);
        assert_eq!((st.as_str(), att), ("pending", 1));
        assert!(err.unwrap().contains("429"));
        // Fast-forward next_attempt_at so worker can immediately claim it
        state.outbox.lock().execute("UPDATE outbox SET next_attempt_at = 0 WHERE id = ?1", params![&id]).unwrap();
        assert!(process_one(&state).await);
        let (st, _, mid, _, att) = row_status(&state, &id);
        assert_eq!((st.as_str(), mid.as_deref(), att), ("sent", Some("recovered-id"), 2));

        // Permanent 422 dead-letters immediately on attempt 1
        let EnqueueOutcome::Queued { id: dead_id } = state.outbox.enqueue("app_a", "k-dead", "h2", "bad", None, &raw).unwrap() else { panic!() };
        assert!(process_one(&state).await);
        let (st, _, _, err, att) = row_status(&state, &dead_id);
        assert_eq!((st.as_str(), att), ("dead", 1));
        assert!(err.unwrap().contains("422"));

        // Crash recovery: stale `sending` lock is reclaimed
        let EnqueueOutcome::Queued { id: stale_id } = state.outbox.enqueue("app_a", "k-stale", "h3", "primary", None, &raw).unwrap() else { panic!() };
        state.outbox.lock().execute("UPDATE outbox SET status = 'sending', locked_at = 1 WHERE id = ?1", params![&stale_id]).unwrap();
        assert!(process_one(&state).await);
        assert_eq!(row_status(&state, &stale_id).0, "sent");

        // SMTP transport initialization (verifies rustls/aws-lc-rs provider setup) & MIME assembly
        let mut smtp_providers = HashMap::new();
        smtp_providers.insert("primary".into(), ProviderConfig::Smtp { host: "smtp.example.com".into(), port: Some(587), username: Some("u".into()), password: Some("p".into()), tls: SmtpTls::StartTls });
        smtp_providers.insert("implicit".into(), ProviderConfig::Smtp { host: "smtp.example.com".into(), port: Some(465), username: None, password: None, tls: SmtpTls::Implicit });
        smtp_providers.insert("plain".into(), ProviderConfig::Smtp { host: "127.0.0.1".into(), port: Some(1025), username: None, password: None, tls: SmtpTls::None });
        let _ = test_state(smtp_providers, HashMap::new(), 10, 1);

        let mime = build_mime_message(&msg, "<test-1@example.com>").unwrap().formatted();
        let mime_str = String::from_utf8(mime).unwrap();
        assert!(mime_str.contains("Message-ID: <test-1@example.com>"));
        assert!(mime_str.contains("X-Mail-Stream: transactional"));
        assert!(mime_str.contains("X-Tag-env: test"));
        assert!(mime_str.contains("note.txt"));
    }
}
