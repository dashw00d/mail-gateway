# mail-gateway

A tiny, single-file self-hosted Rust mail gateway built with Axum, a durable SQLite outbox, and pluggable delivery providers.

## Architecture

- **HTTP layer (`axum`)**:
  - `POST /send` — validates payload & headers, enforces constant-time SHA-256 bearer auth, sender-domain allowlist, per-app rate limits, and a required `Idempotency-Key` header (scoped per app; returns `202 Accepted` on deduplicated retries and `409 Conflict` if a key is reused with a different payload).
  - `GET /health` — unauthenticated health check reporting SQLite queue counts (`pending`, `sending`, `sent`, `dead`).
- **Durable outbox (`rusqlite` bundled SQLite + Tokio worker)**:
  - WAL mode + `BEGIN IMMEDIATE` transactions; writes the message straight to SQLite and returns `202 Accepted` immediately.
  - Single background worker wakes immediately via `Notify` (with periodic poll fallback), reclaims stale `sending` locks after a crash, retries transient failures (`429`, `408`, `5xx`, network timeouts, SMTP `4xx`) with capped exponential backoff + `Retry-After` respect, and immediately dead-letters permanent errors (`4xx` validation/auth, SMTP `5xx`, permanent bounces).
- **Pluggable provider layer (`MailSender` trait)**:
  - Normalized `EmailMessage` (`from`, `to`, `reply_to`, `subject`, `html`, `text`, `attachments`, `stream`, `tags`).
  - Built-in adapters for **Cloudflare Email Service** (REST), **Resend** (REST, forwarding the unique outbox UUID as `Idempotency-Key`), **Postmark** (REST), and **SMTP** (`lettre` v0.11 pooled async Tokio + `rustls`/`aws-lc-rs`).
  - Routes per app or per `from` domain (`[domain_routes]`), with automatic fallback on transient `5xx`/`429`/timeout errors.

> **Build note:** Both `reqwest` and `lettre` use `rustls` with `aws-lc-rs` (and `rusqlite` compiles bundled SQLite), so a C compiler (`cc`/`gcc`) is required at build time—no runtime OpenSSL or `libsqlite3` shared libraries needed.

## Quickstart

```bash
git clone https://github.com/dashw00d/mail-gateway.git
cd mail-gateway

# 1. Copy and edit config
cp config.example.toml config.toml

# 2. Generate a SHA-256 key hash for [[apps]]
cargo run -- --hash-key "mg_live_replace_me"

# 3. Export provider secrets referenced via "env:..." in config.toml, then run
export CF_ACCOUNT_ID="..."
export CF_EMAIL_TOKEN="..."
export RESEND_API_KEY="..."
cargo run --release -- config.toml
```

## Example Request

```bash
curl -X POST http://127.0.0.1:8080/send \
  -H "Authorization: Bearer mg_live_replace_me" \
  -H "Idempotency-Key: welcome-user-42" \
  -H "Content-Type: application/json" \
  -d '{
    "from": "Acme <hello@example.com>",
    "to": ["user@example.org"],
    "reply_to": "support@example.com",
    "subject": "Welcome!",
    "text": "Hello from mail-gateway.",
    "html": "<p>Hello from <strong>mail-gateway</strong>.</p>",
    "stream": "transactional",
    "tags": { "category": "welcome" }
  }'
```

Response (`202 Accepted`):

```json
{ "id": "b1f7c4f4-...", "status": "pending", "deduplicated": false }
```

## Testing

```bash
cargo clippy --all-targets -- -D warnings
cargo test
```
