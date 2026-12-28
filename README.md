# CVErt Ops

> **Status: Work in Progress** — CVErt Ops is under active development. Core functionality is implemented and working, but the project is not yet production-ready. APIs may change. `main` is the development branch; install a [release](https://github.com/scarson/cvert-ops/releases). Contributions and feedback are welcome.

CVErt Ops is an open-source vulnerability intelligence and alerting platform. It continuously ingests data from major public CVE feeds, merges them into a single canonical corpus, and lets teams build watchlists and alert rules to stay on top of the vulnerabilities that matter to them. A single static Go binary runs the HTTP API and background workers — no external queue or message broker required.

## Main Goal: Easy for AI Agents to Use

CVErt Ops is built to be used by AI agents and scripts as easily as by people. Every capability is reachable through the HTTP API, and a command-line client and an MCP server work on top of it, so an agent that patches software can look up CVEs, check component versions against affected ranges, poll alert events, and maintain watchlists without a browser session. This shapes the design throughout:

- **API first.** The web UI is a client of the same HTTP API. The API publishes a code-first OpenAPI 3.1 document, returns errors as RFC 9457 Problem Details, and uses cursor pagination, so a client can be generated from the spec and can tell failures apart by status code without parsing messages.
- **API keys for machines.** Org-scoped API keys with role caps let an agent act with no interactive login. A viewer-role key is read-only for the operations an agent uses (search, version checks, alert events, watchlist reads); it can still revoke its creator's API keys and create a new org. A watch-scoped key is limited to those reads and watchlist upkeep. The agent guide, `docs/agents.md` (also served at `/api/v1/agents.md`), says what each key can call, how to read check verdicts, how to poll alert events and how to recover from each error.
- **CLI.** A `cvert` command-line client for scripts: JSON output by default, purl or Trivy JSON input for version checks, and exit codes that distinguish no results, authentication failure, rate limiting, and server errors. `whoami`, the `cves`, `events`, `watchlists` and `rules` commands and `check` with purl or JSON input are built (`docs/client.md`); Trivy input is still to come.
- **MCP.** An MCP server with narrow tool input schemas and compact results, served over streamable HTTP by `cvert-ops serve` at `/api/v1/mcp` with the caller's API key (off by default: `MCP_ENABLED`), and over stdio by `cvert mcp` (`docs/client.md`).

The CLI and MCP design is in `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` (binary layout, commands, exit codes, MCP tool set). Its decisions and the order of delivery are in `dev/plans/2026-12-14-agent-access-decisions-and-delivery-plan.md`.

## Key Features

### Multi-Source CVE Aggregation

CVErt Ops pulls from 10 vulnerability data sources and merges them into a unified view:

- **NVD** — NIST National Vulnerability Database
- **MITRE** — Upstream CVE records
- **CISA KEV** — Known Exploited Vulnerabilities catalog
- **GHSA** — GitHub Security Advisories (with CVE alias resolution)
- **OSV** — Open Source Vulnerabilities
- **EPSS** — Exploit Prediction Scoring System (daily probability scores)
- **MSRC** — Microsoft Security Response Center advisories
- **Red Hat** — Red Hat Security Advisories
- **CSAF** — Common Security Advisory Framework documents
- **Generic** — Configurable adapter for custom or internal feeds
- **Vendor presets** — Built-in CSAF feeds you turn on by name (`CVERTOPS_FEED_PRESETS`): Oracle, Palo Alto Networks, Cisco, Fortinet, Siemens, Schneider Electric, HPE Aruba Networking and CISA ICS advisories

**Vendor presets.** Each preset is a ready-made configuration for the generic adapter that points at a vendor's published CSAF feed (a `changes.csv` directory, a ROLIE feed or an RSS feed of CSAF documents). No vendor-specific code is involved. To turn presets on, list them by name, for example `CVERTOPS_FEED_PRESETS=oracle,paloalto,siemens`. To change one preset's settings, such as its schedule, add a feed file to `CVERTOPS_FEEDS_DIR` that contains `preset: <name>` and only the fields to change. `cvert-ops validate-feeds --list-presets` prints the catalog. Microsoft and Azure advisories come from the MSRC adapter, and Azure Linux comes from OSV. Vendors that do not publish CSAF are not presets: AWS, Google Cloud, F5, Juniper, Check Point and others.

Each source is ingested independently through a shared HTTP client with per-feed circuit breakers (sony/gobreaker v2), SSRF-hardened transport, and response-body size limits. A merge pipeline recomputes the canonical CVE record from all available sources on every update. A material hash (SHA-256 over normalized fields) tracks meaningful changes and drives alert evaluation — cosmetic updates don't trigger false alerts.

### Full-Text Search and Faceted Filtering

The CVE corpus is searchable via PostgreSQL full-text search with a dedicated `tsvector` index. Keyset pagination keeps large result sets fast. Filter by severity, CVSS/EPSS score ranges, CWE IDs, affected products, status, and date ranges.

### Watchlists

Curate lists of CVE IDs your team cares about. Watchlists are org-scoped and support add/remove/list operations through the API and the web UI.

### Alert Rules and a Condition DSL

Define alert rules using a declarative DSL with conditions like:

- CVSS score thresholds (`cvss_score >= 9.0`)
- EPSS probability thresholds (`epss_score >= 0.5`)
- Severity levels (`severity IN (critical, high)`)
- CWE categories (`cwe_ids CONTAINS CWE-79`)
- Affected product patterns (`affected_products MATCHES log4j`)
- Description regex matching (`description MATCHES /remote code execution/i`)

Rules compile to an internal bytecode representation and evaluate across three paths: **realtime** (on CVE upsert when the material hash changes), **batch** (periodic sweep of recently modified CVEs), and **EPSS-specific** (daily sweep for rules that reference EPSS scores). Dry-run support lets you preview what a rule would match before activating it.

### Notification Channels

Alert events fan out to configurable notification channels:

- **Webhook** — Outbound HTTP POST with HMAC signing, SSRF protection, and automatic retry. The channel's `format` sets the body: CVErt Ops JSON (`json`), Slack messages (`slack`) or Microsoft Teams cards (`teams`; setup in [docs/microsoft-teams.md](docs/microsoft-teams.md))
- **Email** — SMTP delivery with templated messages
- **Digest** — Scheduled summary reports with severity threshold filtering

Delivery is transactionally safe — the worker claims a job, commits the transaction, makes the outbound call, then records the result. No open database transactions during HTTP calls. Failed deliveries can be inspected and replayed through the API and the web UI.

### Scheduled Reports

Configure daily or weekly digest reports scoped to an org. Each digest lists the new and changed CVEs since the report's last run that match its severity threshold and, if it names any, at least one of its watchlists, and goes to the bound notification channels. Timezone-aware scheduling ensures reports arrive when expected.

### AI-Powered Features

Optional LLM integration (currently Google Gemini) provides:

- **Natural language search** — Describe what you're looking for in plain English; the LLM translates it to the alert rule DSL
- **CVE summarization** — Generate plain-language summaries of CVE records

AI features are quota-managed per org, with response caching, token/cost tracking, and input sanitization before anything reaches the LLM.

### Multi-Tenant with RBAC

Every org gets full data isolation through dual-layer tenant separation:

1. **Application layer** — Every org-scoped query takes an explicit `orgID` parameter
2. **Database layer** — PostgreSQL Row-Level Security (RLS) policies with `FORCE ROW LEVEL SECURITY` on all org-scoped tables. The database role has `NOBYPASSRLS`. An unset org context returns zero rows (fail-closed).

Four RBAC roles control access: **Owner** > **Admin** > **Member** > **Viewer**. Per-route middleware enforces minimum role requirements. API key authentication is supported with org-scoping and role caps.

### Multi-Factor Authentication

MFA can be required per-org or per-user, with TOTP (authenticator apps) and email OTP as second factors. Enrollment is a multi-step flow gated by pending tokens that encode the remaining MFA requirements directly in their claims — the client can't skip a step by replaying an earlier token. TOTP verification uses `FOR UPDATE` locking with skew-aware step tracking to prevent code replay. Email OTP challenges have per-attempt rate limits and emit security events when exhausted. Admins can reset a user's MFA atomically, and password reset completion itself is MFA-gated.

### Enterprise SSO

Organizations on the Enterprise tier can connect their own OIDC identity provider. Members link their identity to their existing account while signed in, and then sign in at the connection's own address; the API also finds the connection for an email domain. GitHub and Google sign-in are set up for the whole instance.

### SCIM Provisioning

Full SCIM 2.0 support for automated user lifecycle management via your identity provider (Okta, Microsoft Entra ID, Google Workspace, etc.). Bearer-token authenticated endpoints expose standard `/Users` and `/Groups` resources with create/read/update/patch/delete and filter parsing. Group-to-role mappings let you drive RBAC membership directly from IdP groups — changes take effect on the next SCIM sync with no admin action required. Org members can be flagged `scim_exempt` to keep local accounts (emergency access, service accounts) from being deactivated by an IdP sync. A dedicated per-org rate limiter isolates SCIM traffic from the main API budget.

### Site Administration

Site admins get a dedicated set of endpoints and UI views for:

- Feed management (trigger, pause, resume, view logs)
- Org and user management (disable/enable accounts, reset passwords, unlock lockouts)
- Delivery inspection and bulk retry
- System config and audit log access
- Full-text reindexing, config reload and the security event log (endpoints only)
- System health checks (`doctor` command and endpoint)

### Testing

The Go code and the frontend both have extensive test suites, which CI runs on pull requests. Aggregate statement coverage is diluted by generated code (sqlc output), test infrastructure, and CLI boilerplate; the packages where coverage matters most are the business logic: alert DSL, feed adapters, auth, merge, retention, worker.

**Integration tests hit real infrastructure.** Tests that touch the database run against a real PostgreSQL instance (via testcontainers) with full RLS enforcement, real migrations, and seeded data. API tests stand up real HTTP servers and exercise the full middleware stack — auth, RBAC, MFA, SCIM, CSRF, tier enforcement, rate limiting. No mocking away the hard parts.

**Shared test infrastructure** in `internal/testutil/` provides reusable helpers: a managed test database with automatic migration, seed data utilities, a mock OIDC provider for SSO testing, and a local SMTP server for email delivery tests. `testutil.SeedCorpus` seeds a test database with real advisory records from 8 feeds (NVD, MITRE, GHSA, OSV, KEV, MSRC, Red Hat, EPSS) by running captured upstream responses through the real merge pipeline — giving downstream tests (alert evaluation, search, reports) a realistic corpus without hand-crafted fixtures.

**Feed adapter tests** use captured HTTP responses served via `httptest` to verify parsing, streaming, error handling, and rate limit compliance without hitting upstream APIs. Each adapter has a golden-file test that runs real captured responses end-to-end, catching upstream schema drift that unit tests with hand-crafted fixtures cannot detect. Alert DSL tests cover the compiler, evaluator, and all three evaluation paths (realtime, batch, EPSS). Notification delivery tests verify the transactional safety guarantees — claim, commit, deliver, record — with real database state.

The frontend uses Vitest with jsdom and Vue Test Utils for component and composable testing.

A maintained [`testing-pitfalls.md`](dev/testing-pitfalls.md) documents recurring test anti-patterns and hard-won lessons specific to this codebase — things like testcontainers lifecycle gotchas, RLS-aware test setup, and common assertion mistakes. It serves as onboarding material and a guard against regressing on test quality.

## Development Tooling

This project is developed with [Claude Code](https://claude.com/claude-code) using a disciplined, AI-assisted workflow. The development process is as much a part of the project as the code itself.

**Test-driven development** is enforced — every feature and bugfix starts with a failing test. No production code is written without a test that demonstrates the need for it.

**Static analysis** runs on every commit via pre-commit hooks: `golangci-lint` for Go (with `gosec` for security-specific checks) and `oxlint` + `eslint` for the frontend. Linter suppressions require documented justification.

**Documented pitfalls** in [`implementation-pitfalls.md`](dev/implementation-pitfalls.md) and [`testing-pitfalls.md`](dev/testing-pitfalls.md) capture project-specific mistakes and their fixes. These are living documents that grow as new edge cases are discovered, and are checked against code before commits.

**AI-assisted code review** uses specialized bug-hunting agents that perform multi-pass semantic analysis — targeting contract violations, pattern deviations, failure modes, concurrency issues, and error propagation. Periodic project health reviews run adversarial quality assessments across multiple dimensions.

**Supply chain security** — GitHub CodeQL scans on every PR, Dependabot alerts and automated security update PRs for vulnerable dependencies, secret scanning with push protection, and weekly version update PRs for Go modules, npm packages, and GitHub Actions.

**Structured planning** — features are designed in `dev/plans/` before implementation, with research notes in `dev/research-findings/` capturing technical investigations and trade-off analyses for architectural decisions.

## Architecture

CVErt Ops is a single Go binary (`cvert-ops`) with cobra subcommands covering every operational task. A second small binary (`healthcheck`) ships alongside it for container probes.

| Command | What it runs |
|---------|-------------|
| `cvert-ops serve` | HTTP API server + embedded background worker pool |
| `cvert-ops worker` | Standalone worker pool (no HTTP) |
| `cvert-ops migrate` | Database migrations |
| `cvert-ops import-bulk` | Not implemented yet: fails with a message. Planned to bulk-import CVE data from a file |
| `cvert-ops doctor` | System health checks (DB, feeds, config, migrations) |
| `cvert-ops validate-feeds` | Validate feed configuration without running a sync; `--list-presets` prints the vendor presets |
| `cvert-ops quota` | Manage per-org AI quota (`set`/`get`/`list`/`delete`) |
| `cvert-ops rotate-encryption-key` | Rotate the at-rest encryption key with re-encrypt pass |
| `healthcheck` | Minimal container liveness/readiness probe |
| `cvert` | Command-line client of the REST API, a separate binary with no server code (`docs/client.md`) |

The background worker handles feed ingestion, alert evaluation, notification delivery, retention cleanup, and report generation — all via an internal job queue in PostgreSQL. No Redis, no RabbitMQ, no external dependencies beyond Postgres.

### Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Go 1.27 |
| HTTP framework | chi + huma (code-first OpenAPI 3.1) |
| Database | PostgreSQL 18+ with Row-Level Security |
| Queries | sqlc (static) + squirrel (dynamic DSL) |
| Auth | JWT (HS256) + Argon2id + OAuth/OIDC |
| AI | Google Gemini via `google.golang.org/genai` |
| Outbound HTTP | doyensec/safeurl (SSRF protection) |
| Metrics | Prometheus at `/metrics` |
| Frontend | Vue 3 + TypeScript + Vite + Tailwind CSS 4 + shadcn-vue |

### Project Layout

```
cmd/cvert-ops/       CLI entry points (cobra subcommands)
cmd/healthcheck/     Container liveness/readiness probe binary
internal/
  ai/                LLM client, quota
  alert/             Alert DSL compiler and evaluator
  api/               HTTP handlers and middleware (REST + SCIM 2.0)
  audit/             Audit logging
  auth/              JWT, OAuth/OIDC, MFA (TOTP + email OTP), API keys, Argon2id
  config/            Environment-based configuration
  crypto/            Encryption helpers (AES-GCM with AAD binding)
  doctor/            System health check framework
  feed/              Feed adapters + circuit breaker + SSRF-hardened client
  ingest/            Feed ingestion orchestrator
  merge/             CVE merge pipeline
  metrics/           Prometheus counters and histograms
  notify/            Notification channels and delivery
  report/            Scheduled report generation
  retention/         Data retention policies
  search/            Full-text search and facets
  secure/            Security event log and its syslog forwarding
  store/             Repository layer (sqlc + squirrel) + SCIM store methods
  textclean/         Strips markdown links, HTML tags and control characters from untrusted text
  tier/              Subscription tier logic
  worker/            Job queue and worker pool
migrations/          SQL migration files (embedded)
web/                 Vue 3 SPA
```

## Getting Started

### Prerequisites

- Go 1.27+
- PostgreSQL 18+
- Node.js 24+ (for frontend development)
- Docker and Docker Compose (recommended for local Postgres)

### Development Setup

```bash
# Create .env from the example, then set its two required secrets:
#   JWT_SECRET          — openssl rand -base64 32
#   SSO_ENCRYPTION_KEY  — openssl rand -hex 32
cp .env.example .env

# Generate TLS cert for dev Postgres (idempotent)
bash docker/postgres-tls/generate-cert.sh

# Start Postgres + Mailpit
docker compose -f docker/compose.yml --env-file .env up -d

# Load .env into this shell: the binary reads only its process environment.
# Repeat in each new terminal that runs the binary. tr drops the carriage
# returns a Windows checkout gives .env, which would end up in every value.
set -a; . <(tr -d '\r' < .env); set +a
# PowerShell:
#   Get-Content .env | ForEach-Object { if ($_ -match '^([^#]\S+?)=(.*)') { [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') } }

# Run migrations
go run ./cmd/cvert-ops migrate

# Start the backend
go run ./cmd/cvert-ops serve

# In a separate terminal, start the frontend dev server
cd web && npm install && npm run dev
```

The frontend is available at `http://localhost:5173` (Vite proxies API calls to the Go backend on `:8080`). Mailpit UI for email testing is at `http://localhost:8025`.

### Running Tests

```bash
go test ./...                        # All Go tests
go test ./internal/store/... -count=1  # Store tests (needs test DB)
cd web && npm run test:unit          # Frontend unit tests
```

### Linting

```bash
golangci-lint run                    # Go linting
cd web && npm run lint               # Frontend linting (oxlint + eslint)
cd web && npm run type-check         # TypeScript type checking
```

## Configuration

CVErt Ops is configured via environment variables. Copy `.env.example` to `.env` and adjust for your environment. Key variables include:

- `DATABASE_URL` — PostgreSQL connection string of the app, which connects as the restricted `cvert_ops_app` role so that row-level security applies to it
- `DATABASE_URL_MIGRATE` — PostgreSQL connection string for migrations (`cvert-ops migrate`, and `serve` at startup), which connect as the role that owns the schema
- `JWT_SECRET` — Secret for signing JWTs
- `SSO_ENCRYPTION_KEY` — 32-byte hex key (`openssl rand -hex 32`) that encrypts SSO client secrets, TOTP secrets and webhook signing secrets; `serve` and `worker` refuse to start without it
- `REGISTRATION_MODE` — `open` or `invite-only` (default: `invite-only`)
- `SMTP_*` — SMTP server settings for email notifications
- `GEMINI_API_KEY` — Google Gemini API key (optional, for AI features)
- `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` — GitHub OAuth (optional)
- `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` — Google OIDC (optional)

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
