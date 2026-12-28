# Getting Started

Quickstart guide for running CVErt Ops with Docker Compose.

## Prerequisites

- Docker Engine 24+ and Docker Compose v2
- A domain name (for TLS in production) or `localhost` for local dev
- 2 GB RAM minimum (4 GB recommended)

## 1. Clone and Configure

```bash
git clone https://github.com/scarson/cvert-ops.git
cd cvert-ops
git checkout "$(git tag --list 'v*' --sort=-version:refname | head -n 1)"   # the newest release
cp .env.example .env
```

`main` is the development branch and can hold unfinished work. Install a [release](https://github.com/scarson/cvert-ops/releases).

Edit `.env` and set the required variables. Docker Compose builds the app's `DATABASE_URL` from these; `DATABASE_URL` and `DATABASE_URL_MIGRATE` in `.env` are only for running the binary outside Compose, and hold the same two passwords:

```bash
# Required
POSTGRES_PASSWORD=generate-a-random-hex-string
APP_DB_PASSWORD=generate-a-different-random-hex-string
JWT_SECRET=generate-a-random-32-byte-hex-string
SSO_ENCRYPTION_KEY=generate-a-random-32-byte-hex-string

# Required for production
CADDY_HOST=cvert.example.com
EXTERNAL_URL=https://cvert.example.com
HSTS_MAX_AGE=31536000

# SMTP — replace with your mail provider in production
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_TLS=true
SMTP_FROM=noreply@example.com
```

Generate each secret separately. The two database passwords go into connection URLs, so hex avoids characters that would need URL encoding. `SSO_ENCRYPTION_KEY` must be exactly 64 hex characters (32 bytes), which this command gives:

```bash
openssl rand -hex 32
```

`SSO_ENCRYPTION_KEY` encrypts SSO client secrets, TOTP secrets and webhook signing secrets in the database. `serve` and `worker` refuse to start without a valid one, and Compose refuses to start the stack without it. Keep it with your other secrets: data encrypted under a lost key cannot be decrypted.

For local development the values already in `.env.example` work for everything except `JWT_SECRET` and `SSO_ENCRYPTION_KEY`, which you generate.

Postgres applies `APP_DB_PASSWORD` when it first initializes an empty data volume. To change it later, follow the [app database password runbook](runbooks/app-db-password.md).

## 2. Generate the Postgres TLS Certificate

```bash
bash docker/postgres-tls/generate-cert.sh
```

This creates the self-signed certificate the Postgres container serves, in development and production. The app connects with `sslmode=require` over the internal Docker network. Idempotent — skips if certs already exist.

## 3. Start Services

**Development:**

```bash
docker compose -f docker/compose.yml --env-file .env up -d
```

This starts PostgreSQL and Mailpit (dev mail catcher).

**Production (with app + Caddy reverse proxy):**

```bash
export CVERT_OPS_VERSION=$(git describe --tags)   # the version the app reports
docker compose -f docker/compose.yml -f docker/compose.prod.yml \
  --profile app --env-file .env up -d
```

## 4. Run Migrations

With `--profile app`, the one-shot `migrate` service runs as the Postgres superuser before the app starts. For manual control when running the binary outside Compose:

```bash
go run ./cmd/cvert-ops migrate
```

Or with the Docker image:

```bash
docker compose -f docker/compose.yml --env-file .env --profile app run --rm migrate
```

## 5. Create First Admin User

Register the first user with an email address and a password, at `/register` in the web UI or through `POST /api/v1/auth/register`. This works in both registration modes. That user is the site admin and the owner of a first organization.

An instance has at most one site admin, and neither the API nor the web UI can change who it is. Set it in the database in two cases:

- The first user signed up through GitHub or Google, which makes nobody site admin.
- Another user is to be the site admin.

The command takes the role from its holder, if there is one, and gives it to the account with the address you put in place of `admin@example.com`:

```bash
docker compose -f docker/compose.yml --env-file .env exec postgres psql -U cvert_ops -d cvert_ops \
  -c "UPDATE users SET is_site_admin = false WHERE is_site_admin; UPDATE users SET is_site_admin = true WHERE lower(email) = lower('admin@example.com');"
```

The last line of its output must be `UPDATE 1`. `UPDATE 0` means that no account has that address, and that the instance has no site admin until you run the command with the right one.

The site admin manages users, organizations, feeds and deliveries in the web UI, from `/admin/dashboard`. After a change in the database, reload the web UI to see the admin pages.

## 6. Verify Installation

Run the built-in doctor command to check system health:

```bash
docker compose -f docker/compose.yml --env-file .env --profile app exec app /cvert-ops doctor
```

Or outside Compose:

```bash
go run ./cmd/cvert-ops doctor
```

Or via the API (requires site admin):

```
GET /api/v1/admin/doctor
```

The doctor checks:
- Database connectivity and migration status
- Row-level security: enabled and forced on every org-scoped table
- Feeds: each scheduled feed has completed a run recently enough for its own schedule (with `FEED_SCHEDULER_ENABLED=false`, only that no feed keeps failing)
- SSRF protection: the webhook client refuses private addresses
- Security header configuration
- Encryption key sentinel: `serve` and `worker` write it at startup under `SSO_ENCRYPTION_KEY`; the check fails if it decrypts with neither configured key

All checks should show `pass`, except that `feed_schedule` warns on a new installation until every feed has completed its first run (see [First Import](#first-import)). The command exits with an error status on a warning as well as on a failure; the API answers `503` only on a failure. Any `warn` or `fail` status includes a message explaining the issue.

### First Import

The first run of each feed reads everything its source has. That takes many runs of about 8 minutes each. A run ends at its time limit and the next one, which starts within a minute, continues where it stopped, so you can stop and start the server at any time. If a feed was running when the server stopped, that feed can take up to 12 minutes to continue.

| Feed | Size on 2026-12-25 | First import |
|---|---|---|
| NVD | about 454,000 CVEs | about 4 hours, on a server with 4 CPUs that was busy with other work. Storing the records sets the pace; without an API key, reading 21 years of windows without records adds about 6 minutes |
| MSRC | about 11,500 documents, one a second | about 3.5 hours |
| Red Hat | about 73,000 CVEs, two a second | at least 10 hours |
| OSV | about 990,000 advisories, 2.1 GB of archives | not timed |
| CISA KEV, EPSS | one file | minutes |

These are times for one feed. The feeds of one process take turns, apart from EPSS, so the whole import takes the times together. A second process (`cvert-ops worker`) imports a second feed at the same time, and two processes never run the same feed. The imports of MITRE, OSV and GHSA were not timed.

The OSV import downloads one archive for each ecosystem and keeps the one it is reading on disk, in the directory for temporary files, until it has read it. The largest, Ubuntu's, is 1 GB. A server that stops loses the archive and downloads it again. OSV's records for Chainguard, MinimOS and Wolfi are not imported, and version checks, alert rules and watchlists refuse these ecosystems.

Get an NVD API key all the same: without one NVD allows 5 requests in 30 seconds instead of 50, and refusals are more likely. A source that refuses requests (`429`) or is overloaded (`502`, `503`) delays the import and does not start it again: the server waits as long as the source asks, keeps what it has read, and continues there. See the [feed failure runbook](runbooks/feed-failure.md).

The site admin sees each run and its records at `/admin/feeds`.

## 7. Access the Application

| Endpoint | URL |
|----------|-----|
| Web UI | `http://localhost:5173` (dev) or `https://your-domain.com` (prod) |
| API | `http://localhost:8080/api/v1/` (dev) or `https://your-domain.com/api/v1/` (prod) |
| Mailpit | `http://localhost:8025` (dev only) |
| Healthz | `http://localhost:8080/healthz` (dev) or `https://your-domain.com/healthz` (prod) |
| Readyz | `http://localhost:8080/readyz` (dev) or `https://your-domain.com/readyz` (prod) |

In production only Caddy publishes host ports, so everything else goes through your domain or `docker compose exec`.

## Environment Variables Reference

### Required

| Variable | Description |
|----------|-------------|
| `POSTGRES_PASSWORD` | Postgres superuser password (Docker Compose) |
| `APP_DB_PASSWORD` | Password of the restricted `cvert_ops_app` role (Docker Compose) |
| `DATABASE_URL` | PostgreSQL connection string of the app, as the restricted `cvert_ops_app` role (running the binary outside Compose; Compose builds it) |
| `JWT_SECRET` | HMAC secret for JWT signing (≥32 bytes) |
| `SSO_ENCRYPTION_KEY` | 32-byte hex key (`openssl rand -hex 32`) that encrypts SSO client secrets, TOTP secrets and webhook signing secrets; required by `serve` and `worker` |

### Server

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_ADDR` | `:8080` | HTTP listen address |
| `APP_ENV` | `development` | Environment (`development`, `production`) |
| `EXTERNAL_URL` | `http://localhost:8080` | Public-facing URL |
| `FRONTEND_URL` | `/` | Frontend base path |
| `SHUTDOWN_TIMEOUT_SECONDS` | `60` | Graceful shutdown timeout, for `serve` and `worker` |
| `REGISTRATION_MODE` | `invite-only` | `invite-only` or `open` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `LOG_FORMAT` | `json` | `json` or `text` |

### Database

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL_MIGRATE` | `DATABASE_URL` | Connection string for migrations (`cvert-ops migrate`, and `serve` at startup), as the role that owns the schema |
| `DB_MAX_CONNS` | `25` | Max pool connections |
| `DB_MAX_CONN_IDLE_TIME` | `5m` | Max idle connection lifetime |
| `DB_STATEMENT_TIMEOUT_MS` | `14000` | Statement timeout in milliseconds |
| `DB_QUERY_EXEC_MODE` | `cache_describe` | pgx query exec mode: `cache_describe` (works through PgBouncer) or `extended_protocol` (direct connections only) |

### Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `COOKIE_SECURE` | `false` | Set `true` in production (HTTPS) |
| `DBSC_ENABLED` | `true` | DBSC (device-bound sessions in Chrome and Edge) is active when this is true and `COOKIE_SECURE` is true. Setting it to false stops new registrations; sessions already bound keep renewing. Keep `COOKIE_SECURE` true while DBSC is in use: a bound session's instructions tell Chrome its cookie is `Secure`, so after `COOKIE_SECURE` is switched off Chrome treats the cookie the server then sets as missing. |
| `SSO_DOMAIN_VERIFICATION` | `true` | An organization proves that it controls an SSO email domain by a DNS TXT record before SSO discovery uses it. The app looks the record up through the DNS servers of its host, so use resolvers you trust, ideally ones that validate DNSSEC. Set `false` only for testing: a domain then counts as soon as it is listed |
| `LOCKOUT_THRESHOLD` | `5` | Failed login attempts before lockout |
| `LOCKOUT_DURATION` | `15m` | Account lockout duration |
| `CORS_ALLOWED_ORIGINS` | (none) | Comma-separated allowed origins |
| `TRUSTED_PROXIES` | (none) | CIDR ranges for trusted proxies |

### SMTP

| Variable | Default | Description |
|----------|---------|-------------|
| `SMTP_HOST` | (none) | SMTP server hostname. Unset or empty: the instance has no mail server and sends no email |
| `SMTP_PORT` | `1025` | SMTP server port |
| `SMTP_FROM` | `cvert-ops@localhost` | From address for emails |
| `SMTP_USERNAME` | (none) | SMTP auth username |
| `SMTP_PASSWORD` | (none) | SMTP auth password |
| `SMTP_TLS` | `false` | Enable STARTTLS |
| `INVITATION_MAX_PER_ADDRESS_PER_HOUR` | `3` | Most invitation emails to one address in an hour, from all organizations together |
| `INVITATION_MAX_PER_ORG_PER_HOUR` | `50` | Most invitation emails from one organization in an hour |

### OAuth / SSO (optional)

| Variable | Description |
|----------|-------------|
| `GITHUB_CLIENT_ID` | GitHub OAuth app client ID |
| `GITHUB_CLIENT_SECRET` | GitHub OAuth app secret |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | Google OAuth client secret |
| `SSO_ENCRYPTION_KEY_PREVIOUS` | Previous encryption key, set during key rotation so values encrypted under it can still be decrypted (see [Required](#required) for `SSO_ENCRYPTION_KEY`) |

### Feed Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `NVD_API_KEY` | (none) | NVD API key (recommended for higher rate limits) |
| `GITHUB_GHSA_TOKEN` | (none) | GitHub token for the GHSA feed (recommended for higher rate limits) |
| `FEED_SCHEDULER_ENABLED` | `true` | Fetch the feeds automatically, built-in and generic. With `false`, a site admin can still run a feed by hand; alert rules, digests and retention cleanup run either way |

## Next Steps

- [Production Hardening](production.md) — TLS, backups, monitoring
- [TLS Configuration](tls.md) — TLS termination options
- [Upgrading](upgrading.md) — Version upgrade procedures
