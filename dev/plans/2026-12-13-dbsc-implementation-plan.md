# Device Bound Session Credentials (DBSC) Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (or superpowers:executing-plans in a fresh session) to implement this plan task by task.

**Goal:** Bind browser sessions to the device in Chrome and Edge through DBSC, so that a copy of the browser profile loaded on another device cannot renew the session, while every other browser keeps today's refresh-token rotation.

**Architecture:** Add a session concept the code lacks: a `browser_sessions` row per full sign-in, referenced by its refresh tokens and named in the access token as `sid`. `/auth/me` offers DBSC registration for an unregistered session; a registration endpoint stores the browser's public key; a DBSC refresh endpoint issues single-use challenges, verifies signed proofs against the stored key and sets a fresh access cookie. The first successful DBSC refresh confirms the session, which retires its refresh tokens and clears the refresh cookie, so from then on the session renews only through DBSC. Every change to a session's state takes the session row's lock in one transaction.

**Tech stack:** Go 1.27, huma + chi, sqlc, golang-migrate, golang-jwt/jwt/v5 (already a direct dependency; ES256 and RS256 verification), `crypto/ecdsa.ParseUncompressedPublicKey` and `crypto/rsa` from the standard library for JWK parsing. No new dependencies.

**Sources this plan implements (read both before Task 1):**

- `dev/plans/2026-12-13-session-device-binding-design.md`, section "DBSC" (the session design and its lifecycle rules) and "Decisions for Sam".
- `dev/plans/2026-12-13-dbsc-prototype-results.md` (what Chrome 158 and Edge 159 actually do, with the exact wire syntax in Q2 and the status-code rules in Q7 and Q8).
- `dev/prototypes/dbsc/proof.go` (proof verification that worked against Chrome; Task 6 moves it into production code).

**Code drift since this plan was written.** Line numbers in this plan were read on `dev` at `d61eb363`. PR scarson/CVErt-Ops#314 (request-context log attributes, merged after the plan) shifted them by a few lines and changed three things the tasks touch. Find functions by name, not line number.

- `refreshHandler` and `refreshGrace` call `ctx = logpkg.Enrich(ctx, "user_id", user.ID)` once the session is valid. Task 5 keeps this: after `RefreshBrowserSession` returns `RefreshRotated` or `RefreshGrace`, enrich `ctx` with `res.User.ID` before signing. The DBSC endpoints (Tasks 8 and 9) do the same once a proof is accepted.
- `meHandler`, `changePasswordHandler` and `acceptInvitationHandler` now call `srv.activeAccessToken(ctx, token)` (`internal/api/auth_mfa.go`), which returns an enriched `ctx`, the claims and `ok`; `pendingSessionUser` also returns a `ctx` now. Task 8's offer uses the `claims` from `activeAccessToken`. Task 7's `endSessionNamedByAccessCookie` only reads `sid`, so it parses the token itself and does not need `activeAccessToken`.
- `internal/testutil/logcapture.go` adds `testutil.CaptureDefaultLog(t, format, opts)`, which returns a `*CapturedLog` with `JSONRecords(t, key, value)`. It refuses to run in a parallel test. Use it wherever this plan says to capture `slog` output.

---

## Status

| Task | Subject | Status |
|---|---|---|
| 1 | Migrations: `browser_sessions`, `dbsc_challenges`, `refresh_tokens.session_id` | ✅ commit 1 |
| 2 | Store: session creation and the single-transaction refresh decision | ✅ commit 1 |
| 3 | Store: DBSC registration, renewal, confirmation, ending, challenges | ✅ commit 2 |
| 4 | Access token `sid` claim; sign-in creates the session | ✅ commit 1 |
| 5 | `/auth/refresh` on the session model | ✅ commit 3 |
| 6 | DBSC proof verification (`internal/auth/dbsc.go`) | ✅ commit 5 |
| 7 | Sign-in ends the earlier session; logout ends the session | ✅ commit 4 |
| 8 | Registration offer on `/auth/me`; registration endpoint | ✅ commit 6 |
| 9 | DBSC refresh endpoint | ✅ commit 7 |
| 10 | Routing, CSRF exemption, config switch, inventories, metrics | ✅ commit 8 (with the group C review fixes) |
| 11 | Retention for sessions and challenges | ✅ commit 9 |
| 12 | HTTPS for local development and the DBSC test runbook | ✅ commit 10 |
| 13 | Documentation: PLAN.md, deferred features, pitfalls | ✅ commit 11 |
| 14 | Chrome and Edge verification run | ✅ commit 12 (with the group D review fixes) |

Update this table and add a one-line note under a task's heading when it ships or is deferred.

## Decisions this plan assumes

Sam's answers to the design spike's "Decisions for Sam" table were not recorded when this plan was written (2026-12-13). The plan follows the spike's recommendations; each is a constant or a small branch, so a different answer changes the named place only. Sam confirmed every assumed answer below on 2026-12-14 (UTC), before execution started.

| Decision | Assumed answer | Where it lives |
|---|---|---|
| Build DBSC, no DPoP | Yes | The whole plan |
| At confirmation, retire the session's refresh tokens and clear the refresh cookie | Yes | Task 3, `RenewDBSCSession` |
| A refresh token of a confirmed or ended session: 401 with a security event, no `token_version` increment | Yes | Task 2 and Task 5 |
| Access-token lifetime for bound sessions | 10 minutes (`boundAccessTokenTTL`) | Task 8, Task 9 |
| Session lifetime | Renewed by use; ends after 7 days without a renewal (`sessionIdleTTL = refreshTokenTTL`) | Task 2, Task 3 |
| Wait for a second engine | No | — |

Decisions this plan makes itself, with the reason:

- **The DBSC session identifier is the `browser_sessions.id` UUID.** It is random, it is not a credential (holding it only earns a challenge), and each row registers at most once outside the lapse rule, so Chrome's "a registration under an existing identifier replaces that session" never surprises us.
- **Registration finds its session from the proof's `jti` (the registration challenge) only.** The challenge is single-use and stored against the session it was issued to; the `authorization` parameter is not sent. The prototype needed `authorization` only because it kept challenges per cookie.
- **Challenges are stored as SHA-256 hashes** in their own table, `dbsc_challenges`, so a database read does not hand out live registration challenges.
- **A sign-in ends the earlier session at the start of every sign-in, not only at its end.** The password sign-in ends it in `issueSignInTokens` (credentials verified). The provider flows end it in the three provider start handlers (GitHub, Google, OIDC login). The SPA reaches the GitHub and Google starts by setting `window.location.href` (`web/src/views/LoginView.vue:119–125`), a navigation from our own origin; the OIDC start has no SPA entry point and is reached by navigating to its URL, which is browser-initiated. Chrome holds either kind of navigation for a refresh when the bound cookie has expired (results Q9: browser-initiated requests and initiators inside the scope may trigger a refresh), so the start request carries the earlier session's cookie. The provider callbacks and `issueFullAuthTokens` end any session their own cookie names as well. This removes the need for `allowed_refresh_initiators`: whatever initiator Chrome gives a callback that a provider's page started, the earlier session was already ended at the start. The cost: a user who starts a provider sign-in while signed in and abandons it at the provider is signed out.
- **DBSC is active only when `COOKIE_SECURE` is true and `DBSC_ENABLED` (new, default true) is true.** Chrome processes DBSC only over TLS, and a deployment served over HTTPS must set `COOKIE_SECURE` (`validateConfig` enforces it outside development). `DBSC_ENABLED=false` stops new registration offers; the registration and refresh endpoints keep serving, so sessions already confirmed (which no longer have a refresh token) keep working.
- **The session's scope excludes only `/assets/`** (the SPA's static files), so an expired bound cookie does not hold every script and stylesheet request. Sign-in, logout and all API routes stay in scope. The instructions omit `scope.origin` and the specification's `domain`: Chromium defaults them to the registration request's origin and `*` (`session_json_utils.cc`, 158), which keeps working behind Caddy or the Vite proxy.
- **The refresh endpoint refuses a request whose `Sec-Fetch-Site` is not `same-origin`**, the project-policy check from the spike. Chrome's DBSC requests always send `same-origin` (results, Q10). No `Origin` comparison against `EXTERNAL_URL`: it would add a configuration dependency that signs everyone out when wrong, and adds nothing over fetch metadata for browsers.
- **A refresh carrying a live access cookie of a different, newer session ends the refreshing session.** The spike proposed this rule and the prototype did not test it; Task 9 implements it with Go tests, which are its acceptance criteria, and Task 14 records whether Chrome produces the case.
- **`ConsumeRefreshToken` is replaced by `RefreshBrowserSession`**, one transaction under the session-row lock that makes the whole refresh decision (normal rotation, grace, reuse, closed session). The spike requires the grace and reuse decisions under the lock; splitting them across methods would leave the window it describes. Existing refresh tests keep their intent and move to the new method (Task 2 and Task 5 say how).
- **No backward compatibility.** The migration deletes every existing refresh token, so every user signs in again once. The project has no users other than dev testers (CLAUDE.md), and Sam's rule is that no backward compatibility is built without his approval.

## Execution strategy

**Prerequisites, before Task 1.** This plan and its sources reach `dev` through the PR that adds the plan. Before creating the execution worktree: `git fetch origin`; confirm `origin/dev` contains `dev/plans/2026-12-13-dbsc-implementation-plan.md`, `dev/plans/2026-12-13-dbsc-prototype-results.md` and `dev/prototypes/dbsc/proof.go`; bring local `dev` up to `origin/dev` with a fast-forward only (if local `dev` has commits of its own or is checked out with local changes, stop and ask Sam); then create the worktree from local `dev` (CLAUDE.md, "Worktree base branch"). In the new worktree: copy `web/dist` from the main checkout (`cp -r ../../../web/dist web/dist`) and run `cd web && npm ci`, which `generate-api`, type checking and the frontend tests need.

Recommended: a **fresh session** in a new worktree from `dev`, running `superpowers:subagent-driven-development` with one implementer subagent per task, in the order of the table below. Nearly every task edits `internal/api/auth.go`, `internal/api/auth_mfa.go` or `internal/store/browser_session.go`, so parallel implementers would conflict; Tasks 11 and 12 are the only independent ones and are small. The plan is self-contained, and the session that wrote it has used much of its context on the prototype. Before the PR, run up to three codex review rounds on the branch (Sam's standing preference for design batches and their PRs).

**Execution order, commits and reviews.** This table is the authority on order and commit boundaries; where a task's text seems to say otherwise, follow the table. An implementer never commits a state the table does not list as a commit point, and never commits failing tests.

| Order | Task | Depends on | Commit | Verification (commands below the table) | Review group |
|---|---|---|---|---|---|
| 1 | 1 Migrations | — | part of commit 1 | — | A |
| 2 | 2 Store: session creation, refresh decision | 1 | part of commit 1 | — | A |
| 3 | 4 `sid` claim; sign-in creates the session | 1, 2 | **commit 1** | V1 | A |
| 4 | 3 Store: DBSC operations | 1, 2 | commit 2 | V2 | B |
| 5 | 5 `/auth/refresh` on the session model | 2, 3, 4 | commit 3 | V3 | B |
| 6 | 7 Sign-in and logout end sessions; remove store methods left without callers | 3, 4, 5 | commit 4 | V4 | B |
| 7 | 6 Proof verification | — | commit 5 | V5 | C |
| 8 | 8 Offer and registration | 3, 4, 6 | commit 6 | V6 | C |
| 9 | 9 Refresh endpoint | 3, 6, 8 | commit 7 | V7 | C |
| 10 | 10 Routing, CSRF, config, metrics | 8, 9 | commit 8 | V8 | C |
| 11 | 11 Retention | 1 | commit 9 | V9 | D |
| 12 | 12 Development HTTPS | — | commit 10 | V10 | D |
| 13 | 13 Documentation | all code tasks | commit 11 | — | D |
| 14 | 14 Browser verification | all | commit 12 (results doc) | V12, the full suites | D |

Each review group's batch review runs when the group's last task in this order is done, before that task's commit. An implementation-log entry goes with every commit (CLAUDE.md "Development Workflow"; naming in `dev/implementation-log/README.md`).

**Verification commands.** Run each block as written. A `-run` filter that matches nothing still exits 0, so before trusting a filtered command, run it once with `-list` in place of `-run` (same pattern) and confirm it lists the tests the task added or changed. A flag ends Go's package list, so packages that need different filters get separate commands.

```bash
# V1 (commit 1: Tasks 1, 2, 4)
go build ./...
go vet ./...
go test ./migrations -run TestBrowserSessionsMigrationRoundTrip -count=1
go test ./internal/store ./internal/auth ./internal/retention -count=1
go test ./internal/testutil -run 'TestWaitForLockWait' -count=1
go test ./internal/api -count=1 -timeout=600s
go test ./cmd/cvert-ops -run '^TestNewAPIServer_AuditsMutations$' -count=1
# The whole API package runs here: the IssueAccessToken signature change touches tests across it.

# V2 (commit 2: Task 3)
go test ./internal/store -count=1

# V3 (commit 3: Task 5)
go test ./internal/api -run 'TestRefresh|TestLogout' -count=1
go test ./internal/store ./internal/secure -count=1

# V4 (commit 4: Task 7)
go test ./internal/api -run 'TestLogin|TestLogout|TestMFA|TestTOTP|TestEmailOTP|TestEnrollment|TestProviderStart|TestProviderSignIn|TestChangePassword|TestRefresh|TestOpenAPISpec' -count=1
go test ./internal/store -count=1

# V5 (commit 5: Task 6)
go test ./internal/auth -count=1

# V6 (commit 6: Task 8)
go test ./internal/api -run 'TestMe_|TestDBSCRegister|TestOpenAPISpec' -count=1

# V7 (commit 7: Task 9)
go test ./internal/api -run 'TestDBSCRefresh|TestDBSCRegister|TestMe_|TestRefresh' -count=1
go test ./internal/secure -count=1

# V8 (commit 8: Task 10)
go test ./internal/api -run 'TestCSRF|TestOpenAPISpec|TestKeyScopeRouteInventory|TestDBSC|TestMe_' -count=1
go test ./internal/config ./internal/metrics -count=1

# V9 (commit 9: Task 11)
go test ./internal/retention ./internal/store -count=1

# V10 (commit 10: Task 12)
bash scripts/dev-tls-cert.sh
bash scripts/dev-tls-cert.sh
(cd web && npm run type-check && npm run lint)

# V12 (commit 12: before committing the results doc)
set -o pipefail
go test ./... -count=1 -timeout=600s 2>&1 | tee test-run.log
(cd web && npm run test:unit -- --run) 2>&1 | tee web-test-run.log
```

Read both logs in full before commit 12; a failure in either blocks it.

## Rules for every task

Every task begins with:

```
BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (this repo keeps it in dev/, not docs/pitfalls/)
Follow TDD: write failing test → implement → verify green.
```

Every task ends with:

```
BEFORE marking this task complete:
1. Review tests against dev/testing-pitfalls.md
2. Verify test coverage (error paths? edge cases?)
3. Run tests and confirm green
```

After each group (A, B, C, D):

```
After completing this group:
Review the batch from multiple perspectives. Minimum 3 review rounds.
If round 3 still finds issues, keep going until clean.
```

Standing rules, which every task's text assumes:

- **Worktree setup.** Done once, in "Prerequisites" above: `web/dist` copied (Go embeds it; without it `internal/api` and `cmd/cvert-ops` fail to build) and `npm ci` run in `web/`.
- **Code in this plan.** Go blocks headed by a complete `func` signature are the signatures to implement. Numbered steps and short calls in prose (for example `LoadDBSCKey(sessionID, now)`) are pseudocode for the algorithm: the full signature, with `ctx` and the error return, is the one given where the function is defined.
- **Test scope.** Run only the tests that cover the change (`go test ./internal/store -run 'TestBrowserSession' -count=1`). Docker is shared with other sessions; never run `go test ./...` except at the end of the plan (global CLAUDE.md, "Running Test Suites"). Integration tests need Docker; if Docker is down, stop and report it, never "compiles, tests not run".
- **Store conventions.** `browser_sessions`, `dbsc_challenges` and `refresh_tokens` are global tables without RLS. Every store method this plan adds or changes runs in `s.withBypassTx` (`dev/implementation-pitfalls.md` DB-17, transaction helper selection). Existing methods this plan does not otherwise change (`GetRefreshToken`, `DeleteExpiredRefreshTokens` in `internal/store/auth.go`) keep their direct `s.q` calls: do not convert them. A method left with no production caller (after Task 7, check `CreateRefreshToken` and `MarkRefreshTokenUsed`) is removed, and its tests' assertions move to the method that replaced it. Never query `s.db` directly.
- **Clock.** Every timestamp a store method of this plan writes or compares comes from its `now` parameter, never PostgreSQL `now()`, so decisions compare values from one clock (`dev/implementation-pitfalls.md` NOTIFY-20). This includes `refresh_tokens.used_at`: Task 2 changes `MarkRefreshTokenUsedIfUnused` and `MarkRefreshTokenUsed` to take `@used_at`. Tests build `now := time.Now().UTC().Truncate(time.Microsecond)` (PostgreSQL stores microseconds) and compare times with `Equal`.
- **Generated OpenAPI artifacts.** A task that adds a cookie parameter or a response header to a huma operation changes the served spec. In that commit, regenerate both artifacts: `GENERATE_OPENAPI=1 go test ./internal/api -run TestOpenAPISpec$ -count=1` (writes `openapi.json` at the repository root; see `internal/api/openapi_test.go:2`), then `cd web && npm run generate-api` (writes `web/src/lib/api/schema.d.ts`, which CI compares). Then run `go test ./internal/api -run TestOpenAPISpec -count=1` without the variable (`dev/implementation-pitfalls.md` API-17).
- **Config literals in tests.** API test servers build `config.Config` literals, which do not get `envDefault` values; a test that needs DBSC active sets both `CookieSecure: true` and (from Task 10) `DBSCEnabled: true`.
- **TLS test servers.** DBSC tests use `httptest.NewTLSServer` and a client from `ts.Client()` with a `net/http/cookiejar` jar, so `Secure` cookies are stored and sent as in a browser.
- **Security events in tests** are written asynchronously; read them with the existing `flushAndQueryEvents` helper (`internal/api/auth_mfa_test.go:2521`) on a server built like `newMFAServerWithEvents` (`:2498`), never with sleeps.
- **sqlc.** After editing `.sql` files run `sqlc generate`. This checkout uses `core.autocrlf=true`, so the generator marks every generated file modified; restore the ones without content changes (`git diff --ignore-cr-at-eol --stat`, then `git restore` with a pathspec that excludes the changed files) and check `git status --short` (global CLAUDE.md, "Code Generators in a CRLF Checkout").
- **Migrations.** Never write a semicolon in a migration comment, ABOUTME lines included (`dev/implementation-pitfalls.md` DB-16, golang-migrate splits on every `;`). Every `CREATE INDEX` is `CONCURRENTLY`, with `-- migrate:no-transaction` as the first line of both files (DB-19).
- **JWT parsing.** Every parse names its methods with `jwt.WithValidMethods` (AUTH-3, algorithm confusion and `alg: none`).
- **One-time values** (challenges) are consumed with a single conditional `UPDATE ... RETURNING` (AUTH-23).
- **Comments and names** follow CLAUDE.md: ABOUTME header on new files, no "new"/"legacy"/"improved", no comments about what changed.
- **Lint.** `golangci-lint run --allow-parallel-runners ./...` before each commit (the lock is host-wide; global CLAUDE.md).
- **Pristine test output.** A test that drives a refusal the handler logs (a bad proof, a store error) captures `slog` output and asserts the expected message; nothing else may log at warning or above during a test (CLAUDE.md, "Testing").
- **Inducing a store error in an API test.** Each test has its own database clone, so break only the statement under test inside that clone, for example `ALTER TABLE dbsc_challenges ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID` (refuses every insert) or `ALTER TABLE browser_sessions ADD CONSTRAINT test_refuse_end CHECK (ended_at IS NULL) NOT VALID` (refuses ending a session). Do not close the pool or cancel contexts: that breaks every other query of the request too.
- **Commit** at the commit points of the execution table, with a conventional message and an implementation-log entry file (`dev/implementation-log/README.md` gives the naming).

Constants used across tasks (defined in Task 4 in `internal/api/browser_session.go`, a new file):

```go
const (
	// boundAccessTokenTTL is the access-cookie lifetime for a session registered
	// with DBSC. Chrome refreshes 120 s before expiry and signs at most 6 times
	// per 9 minutes, so this must stay well above about 3.5 minutes.
	boundAccessTokenTTL = 10 * time.Minute
	// sessionIdleTTL ends a session not renewed for this long.
	sessionIdleTTL = refreshTokenTTL
	// dbscRegistrationChallengeTTL bounds how long a registration offer stays usable.
	dbscRegistrationChallengeTTL = 5 * time.Minute
	// dbscRefreshChallengeTTL bounds how long a refresh challenge stays usable.
	// Challenges sent in advance must outlive the bound cookie.
	dbscRefreshChallengeTTL = 15 * time.Minute
	// dbscOfferInterval is the shortest time between two registration offers
	// for one session, so repeated /auth/me calls do not spend Chrome's signing quota.
	dbscOfferInterval = 2 * time.Minute
	// dbscRegistrationLapse is how long a registered session may stay
	// unconfirmed before it may be offered registration again.
	dbscRegistrationLapse = 2 * boundAccessTokenTTL
	// dbscRequestDeadline bounds the work of one DBSC request. Chrome holds the
	// user's request for up to 20 s per refresh request, so answer 503 well before.
	dbscRequestDeadline = 5 * time.Second
)
```

---

## Task 1: Migrations

Shipped in commit 1, with three changes from the schema below. The project's migration runner sends each statement of a file on its own in autocommit (`dev/implementation-pitfalls.md` DB-19), so 000072 brackets its `DELETE` and `ALTER` in `BEGIN`/`COMMIT` after `LOCK TABLE refresh_tokens`, and the concurrent index moved to `000073_refresh_tokens_session_idx` (tested by `TestRefreshTokensSessionMigrationIsAtomic`; the round trip runs 70 → 73 → 70 → 73). `refresh_tokens_session_idx` is a full index, because the `ON DELETE CASCADE` lookup must find used tokens too. 000071 adds `browser_sessions_end_complete CHECK ((ended_at IS NULL) = (end_reason IS NULL))`.

**Files:**
- Create: `migrations/000071_create_browser_sessions.up.sql`, `.down.sql`
- Create: `migrations/000072_refresh_tokens_session_id.up.sql`, `.down.sql`
- Test: `internal/store/browser_session_test.go` (schema test); `migrations/browser_sessions_test.go`, test `TestBrowserSessionsMigrationRoundTrip` (if the migrations are renumbered, change the version boundaries in this test with the file names). `testutil.NewTestDB` only clones a template migrated up once per test binary (`internal/testutil/postgres.go:114`), so it never runs a down migration; the round-trip test does, following `migrations/encrypt_channel_signing_secrets_test.go:43–116`: migrate to 000070, up, check the tables, columns and indexes exist, down to 000070, check they are gone, up again.

Run `/schema-review` on the design below, then `/migration` to write the files. If `dev` has gained migrations 000071 or 000072 since this plan was written, renumber to the next free numbers.

**Schema (000071):**

```sql
-- migrate:no-transaction
-- ABOUTME: Creates browser_sessions (one row per full sign-in, the unit DBSC binds to a device)
-- ABOUTME: and dbsc_challenges (single-use registration and refresh challenges, stored hashed).

CREATE TABLE IF NOT EXISTS browser_sessions (
    id                   uuid        NOT NULL,
    user_id              uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_version        int         NOT NULL,
    created_at           timestamptz NOT NULL,
    last_renewed_at      timestamptz NOT NULL,
    idle_expires_at      timestamptz NOT NULL,
    ended_at             timestamptz NULL,
    end_reason           text        NULL CHECK (end_reason IN ('logout', 'sign_in', 'invalid_proof', 'user_state')),
    dbsc_public_key      jsonb       NULL,
    dbsc_alg             text        NULL CHECK (dbsc_alg IN ('ES256', 'RS256')),
    dbsc_registered_at   timestamptz NULL,
    dbsc_confirmed_at    timestamptz NULL,
    CONSTRAINT browser_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT browser_sessions_key_complete CHECK ((dbsc_public_key IS NULL) = (dbsc_alg IS NULL) AND (dbsc_public_key IS NULL) = (dbsc_registered_at IS NULL)),
    CONSTRAINT browser_sessions_confirmed_needs_key CHECK (dbsc_confirmed_at IS NULL OR dbsc_registered_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS dbsc_challenges (
    challenge_hash  bytea       NOT NULL,
    session_id      uuid        NOT NULL REFERENCES browser_sessions(id) ON DELETE CASCADE,
    purpose         text        NOT NULL CHECK (purpose IN ('registration', 'refresh')),
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    used_at         timestamptz NULL,
    CONSTRAINT dbsc_challenges_pkey PRIMARY KEY (challenge_hash)
);

CREATE INDEX CONCURRENTLY IF NOT EXISTS browser_sessions_user_idx ON browser_sessions (user_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS browser_sessions_idle_idx ON browser_sessions (idle_expires_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS dbsc_challenges_session_idx ON dbsc_challenges (session_id, purpose, created_at);
CREATE INDEX CONCURRENTLY IF NOT EXISTS dbsc_challenges_expires_idx ON dbsc_challenges (expires_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON browser_sessions TO cvert_ops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON dbsc_challenges TO cvert_ops_app;
```

No column has a `DEFAULT now()`: every timestamp is written from the application's `now` parameter (see "Clock" in the rules above).

**Schema (000072):**

```sql
-- migrate:no-transaction
-- ABOUTME: Ties every refresh token to its browser session. Existing tokens have no session
-- ABOUTME: and are deleted, which signs every user out once (no users other than dev testers).

DELETE FROM refresh_tokens;
ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS session_id uuid NOT NULL REFERENCES browser_sessions(id) ON DELETE CASCADE;
CREATE INDEX CONCURRENTLY IF NOT EXISTS refresh_tokens_session_idx ON refresh_tokens (session_id) WHERE used_at IS NULL;
```

Down files drop in reverse order (`DROP INDEX CONCURRENTLY IF EXISTS ...`, `ALTER TABLE refresh_tokens DROP COLUMN IF EXISTS session_id`, `DROP TABLE IF EXISTS dbsc_challenges`, `DROP TABLE IF EXISTS browser_sessions`).

**Step 1: failing test.** `TestBrowserSessionSchema` in `internal/store/browser_session_test.go`: with `testutil.NewTestDB`, insert a user, a `browser_sessions` row with only `dbsc_public_key` set (expect a check violation, SQLSTATE 23514), a row with `dbsc_confirmed_at` set and no key (23514), a valid row, a `refresh_tokens` row without `session_id` (23502), and confirm deleting the session cascades to its refresh tokens and challenges.

**Step 2:** run `go test ./internal/store -run TestBrowserSessionSchema -count=1`; expect failure (relation does not exist).

**Step 3:** write the four migration files.

**Step 4:** rerun; expect PASS. The existing refresh-token store tests and every API test that signs in now fail, because inserts lack `session_id`; Task 2 and Task 4 fix them. Every fixture that inserts refresh tokens or calls the changed store methods must be updated within commit 1; as of this plan they are:

| Place | What it does | Change |
|---|---|---|
| `internal/store/auth_test.go:140, 162, 550, 557` and the `ConsumeRefreshToken` tests | call `CreateRefreshToken` | create a session first (`CreateBrowserSession`) and pass its ID |
| `internal/store/auth_test.go:334` | raw `INSERT INTO refresh_tokens` | insert a `browser_sessions` row first, set `session_id` |
| `internal/store/retention_test.go:422, 429` | raw inserts | same |
| `internal/retention/runner_test.go:82` | raw insert | same |
| `internal/api/auth_test.go:1246` (`insertUsedChainLink`) | raw insert of a replacement for an existing token | set `session_id` to the existing token's session; never insert a session row here. Extend `assertRefreshTokenRow` (`auth_test.go:1096`) to compare `SessionID`, so a link put in the wrong session fails |
| `internal/api/disabled_account_test.go:61, 169` | call `CreateRefreshToken` and `ConsumeRefreshToken` | pass a session ID; Task 5 rewrites the `ConsumeRefreshToken` call |
| `internal/store/auth_test.go:165` | calls `MarkRefreshTokenUsed` | pass `now` |

Find any others with `grep -rn "INSERT INTO refresh_tokens\|CreateRefreshToken(\|ConsumeRefreshToken(\|MarkRefreshTokenUsed(" --include=*_test.go internal cmd`.

Fixture rules, so row counts and chain links in existing tests stay as they are:

- A fixture that needs **a new session with its first token** creates both in one step: `CreateBrowserSession` in Go, or the package's raw-SQL helper that inserts a `browser_sessions` row and the token row. It never creates a session and then a separate first token.
- A fixture that **adds a token to an existing session** (a chain link, a second token) passes the existing session's ID: `CreateRefreshToken` with that ID until commit 4 removes it (Task 7), the raw-SQL helper afterwards. It never creates a session per link: every token of one chain belongs to the chain's first token's session.
- Put the raw-SQL helpers in one test file per package (`internal/store`, `internal/api`, `internal/retention`), not copied into each test.

Transitional signatures for commit 1 (Task 2 makes these changes; `sqlc generate` first, then fix every caller the compiler reports):

```go
func (s *Store) CreateRefreshToken(ctx context.Context, jti, userID, sessionID uuid.UUID, tokenVersion int, expiresAt, now time.Time) error
func refreshTokenParams(jti, userID, sessionID uuid.UUID, tokenVersion int, expiresAt, now time.Time) generated.CreateRefreshTokenParams
func (s *Store) MarkRefreshTokenUsed(ctx context.Context, jti, replacedByJTI uuid.UUID, now time.Time) error
func (s *Store) ConsumeRefreshToken(ctx context.Context, oldJTI, newJTI, userID, sessionID uuid.UUID, tokenVersion int, expiresAt, now time.Time) (bool, error)
```

Production callers in commit 1: `issueRefreshPair` (`internal/api/auth.go:730`) gains a `sessionID uuid.UUID` parameter, which `refreshHandler` passes as `stored.SessionID`, and passes `time.Now()`; `logoutHandler` (`auth.go:777`) passes `time.Now()` to `MarkRefreshTokenUsed`. `MarkRefreshTokenUsedIfUnused` has no store wrapper of its own: only `ConsumeRefreshToken` (and later `RefreshBrowserSession`) calls the generated query. Removal schedule: `ConsumeRefreshToken` in commit 3 (Task 5); `CreateRefreshToken` and `MarkRefreshTokenUsed` in commit 4 (Task 7), when they have no production caller left.

**Step 5:** `sqlc generate` (the generated `RefreshToken` and new `BrowserSession` models change), restore unchanged generated files. **Do not commit yet:** commit 1 covers Tasks 1, 2 and 4 (execution table).

---

## Task 2: Store — session creation and the refresh decision

Shipped in commit 1. Additions from review: an idle-expired session answers `RefreshSessionClosed` (`Confirmed=false`); a session deleted while the call waits for its lock answers `RefreshUnknownToken`; the doc comment states the lock order (session row, then token rows, then `users`) and the reliance on READ COMMITTED. `WaitForLockWaiters` and `WaitForLockWait` take `testing.TB` and count only client backends.

**Files:**
- Create: `internal/store/browser_session.go`, `internal/store/queries/browser_sessions.sql`
- Modify: `internal/store/queries/auth.sql` (`CreateRefreshToken` gains `session_id`), `internal/store/auth.go` (`CreateRefreshToken` and `refreshTokenParams` gain a `sessionID` parameter; `ConsumeRefreshToken` gains one too and stores it on the replacement, and `refreshHandler` passes `stored.SessionID`, so the API package keeps compiling until Task 5 removes `ConsumeRefreshToken`)
- Modify: `internal/testutil/lockwait.go` (add `WaitForLockWaiters`, see the `TestConsumeRefreshToken_ConcurrentUse` row of the mapping table below), with a test in `internal/testutil`
- Test: `internal/store/browser_session_test.go`, `internal/store/auth_test.go` (move the `ConsumeRefreshToken` tests)

**What exists:** `Store.ConsumeRefreshToken` (`internal/store/auth.go:206`) inserts the replacement and marks the old token used in one `withBypassTx`; `refreshHandler` (`internal/api/auth.go:573`) reads the token, decides normal, grace or reuse outside any transaction, and calls it.

**What to build:** two store methods.

```go
// CreateBrowserSession stores a new browser session and its first refresh token
// in one transaction.
func (s *Store) CreateBrowserSession(ctx context.Context, p NewBrowserSession) error

type NewBrowserSession struct {
	SessionID        uuid.UUID
	UserID           uuid.UUID
	TokenVersion     int
	Now              time.Time
	IdleTTL          time.Duration
	RefreshJTI       uuid.UUID
	RefreshExpiresAt time.Time
}
```

```go
// RefreshOutcome is what RefreshBrowserSession decided about a presented refresh token.
type RefreshOutcome int

const (
	RefreshUnknownToken    RefreshOutcome = iota // no row for the JTI
	RefreshSessionClosed                         // the session is DBSC-confirmed or ended; nothing changed
	RefreshUserDisabled                          // nothing changed
	RefreshVersionMismatch                       // nothing changed
	RefreshRotated                               // replacement stored; old token marked used by it
	RefreshGrace                                 // used token inside the grace window; re-sign Replacement
	RefreshGraceUnusable                         // used inside the window, but the replacement is unusable
	RefreshReuseDetected                         // used outside the window; users.token_version incremented
)

type RefreshResult struct {
	Outcome   RefreshOutcome
	User      generated.User // set for every outcome except RefreshUnknownToken
	SessionID uuid.UUID
	// For RefreshRotated: the stored replacement. For RefreshGrace: the existing replacement.
	JTI       uuid.UUID
	ExpiresAt time.Time
	// For RefreshSessionClosed: true when the session was confirmed (not ended).
	Confirmed bool
}

// RefreshBrowserSession makes the whole refresh decision for the presented token
// under the session row's lock, in one transaction.
func (s *Store) RefreshBrowserSession(ctx context.Context, p RefreshParams) (*RefreshResult, error)

type RefreshParams struct {
	PresentedJTI uuid.UUID
	NewJTI       uuid.UUID
	Now          time.Time
	RefreshTTL   time.Duration // new token expires at Now + RefreshTTL
	Grace        time.Duration // 30 s today (gracePeriod)
	IdleTTL      time.Duration
}
```

**Queries** (`internal/store/queries/browser_sessions.sql`; `-- name:` lines exactly as below so the generated names match the store code):

```sql
-- name: CreateBrowserSession :exec
INSERT INTO browser_sessions (id, user_id, token_version, created_at, last_renewed_at, idle_expires_at)
VALUES (@id, @user_id, @token_version, @now, @now, @idle_expires_at);

-- name: LockBrowserSession :one
SELECT * FROM browser_sessions WHERE id = $1 FOR UPDATE;

-- name: GetBrowserSession :one
SELECT * FROM browser_sessions WHERE id = $1;

-- name: RenewBrowserSession :exec
UPDATE browser_sessions SET last_renewed_at = @now, idle_expires_at = @idle_expires_at WHERE id = @id;

-- name: EndBrowserSession :exec
UPDATE browser_sessions SET ended_at = @now, end_reason = @end_reason
WHERE id = @id AND ended_at IS NULL;

-- name: RetireSessionRefreshTokens :execrows
UPDATE refresh_tokens SET used_at = @now, replaced_by_jti = jti
WHERE session_id = @session_id AND used_at IS NULL;
```

In `auth.sql`: `CreateRefreshToken` becomes `INSERT INTO refresh_tokens (jti, user_id, token_version, expires_at, session_id, created_at) VALUES (@jti, @user_id, @token_version, @expires_at, @session_id, @created_at)`; `MarkRefreshTokenUsed` and `MarkRefreshTokenUsedIfUnused` set `used_at = @used_at` instead of `now()`. Their store wrappers gain a `now time.Time` parameter (callers pass `time.Now()`).

**`RefreshBrowserSession` logic**, all inside one `withBypassTx`:

1. `GetRefreshToken(PresentedJTI)`; no row → `RefreshUnknownToken`.
2. `LockBrowserSession(token.SessionID)`. Every writer of a session's tokens takes this lock, so the token row re-read in step 3 is stable for the rest of the transaction.
3. Re-read the token with `GetRefreshToken` (it may have been used while this transaction waited for the lock).
4. `GetUserByID(token.UserID)` into `result.User`.
5. Session `ended_at` set → `RefreshSessionClosed` (`Confirmed=false`). Session `dbsc_confirmed_at` set → `RefreshSessionClosed` (`Confirmed=true`). Change nothing.
6. Token unused:
   - user disabled → `RefreshUserDisabled`;
   - `user.TokenVersion != token.TokenVersion` → `RefreshVersionMismatch`;
   - otherwise insert the replacement (`NewJTI`, same `session_id`, `user.TokenVersion`, `Now + RefreshTTL`), `MarkRefreshTokenUsedIfUnused(old, NewJTI)` (it must return the row: the lock makes "already used" impossible here; treat no row as an internal error), `RenewBrowserSession(Now, Now + IdleTTL)` → `RefreshRotated` with `JTI=NewJTI`.
7. Token used, `Now - used_at <= Grace`, checked in the order `refreshGrace` uses today (`internal/api/auth.go:668–699`):
   - replacement absent or already used → `RefreshGraceUnusable` (answered "refresh token invalid", as today);
   - user disabled → `RefreshUserDisabled`;
   - replacement's `token_version` differs from the user's → `RefreshVersionMismatch` (answered "session invalidated", as today);
   - otherwise `RefreshGrace` with the replacement's `JTI` and stored `ExpiresAt`. Store nothing.
8. Token used, outside the window → `IncrementTokenVersion(user)` → `RefreshReuseDetected`.

Errors from any query return `fmt.Errorf("refresh browser session: %w", err)` and roll back. This includes a failed `IncrementTokenVersion`: today the handler logs that failure and still answers 401 with the reuse event (`internal/api/auth.go:648–659`); inside one transaction the failure aborts the decision, so the handler answers 500 and writes no event. That is an intended change: the revocation did not happen, and a 401 with a "reuse detected" event would claim it did. Task 5 tests it.

**Do NOT:** sign JWTs in the store, write security events in the store, or take the user row lock (the session lock serializes the decisions that matter; `IncrementTokenVersion` is a single atomic update).

**Tests** (`internal/store/browser_session_test.go`, real database via `testutil.NewTestDB`). Helpers in that file:

- `createSessionWithToken(t, ctx, db, userID, now) (sessionID, jti uuid.UUID)` calls `CreateBrowserSession`.
- `markSessionConfirmed(t, ctx, db, sessionID, now)` sets, in one SQL `UPDATE`, `dbsc_public_key = '{"kty":"EC"}'`, `dbsc_alg = 'ES256'`, `dbsc_registered_at = now` and `dbsc_confirmed_at = now` (the schema's checks refuse a confirmed row without a key). `markSessionEnded` sets `ended_at` and `end_reason = 'logout'`.

Cases:

- `TestCreateBrowserSession_StoresSessionAndToken`: both rows exist, timestamps equal `Now`, `idle_expires_at = Now + IdleTTL`, token `session_id` set.
- `TestRefreshBrowserSession_Rotates`: outcome `RefreshRotated`; old token used with `replaced_by_jti = NewJTI`; replacement has the session ID and `expires_at = Now + RefreshTTL`; session `last_renewed_at = Now`.
- `TestRefreshBrowserSession_UnknownToken`.
- `TestRefreshBrowserSession_GraceReturnsReplacement`, `_GraceBoundary` (exactly `Grace` → grace; `Grace + 1µs` → reuse), `_GraceReplacementUsed`, `_GraceVersionMismatch`.
- `TestRefreshBrowserSession_ReuseIncrementsTokenVersion`.
- `TestRefreshBrowserSession_DisabledUser` (unused and grace paths), `_VersionMismatch`.
- `TestRefreshBrowserSession_ConfirmedSession` and `_EndedSession`: outcome closed with the right `Confirmed`; no row inserted; `token_version` unchanged.
- `TestRefreshBrowserSession_ConcurrentSameToken`: as specified in the mapping table below (testing pitfalls §1: control the interleaving with `WaitForLockWait`, do not rely on goroutine timing).
- `TestRefreshBrowserSession_WaitsForSessionLock`: hold `SELECT ... FOR UPDATE` on the session in a test transaction, start the call, confirm it is waiting (poll `pg_stat_activity` for a `wait_event_type = 'Lock'` backend running the lock query, the technique `refreshBehindLock` in `internal/api/auth_test.go:1204` uses), apply `markSessionConfirmed`'s update in the test transaction and commit; the call returns `RefreshSessionClosed`, `Confirmed=true`, and stored nothing.
- `TestRefreshBrowserSession_InsertFails`: add `ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID` in the test's database; the call returns an error wrapping SQLSTATE 23514 naming `test_refuse_insert`; the old token is unused with no replacement; the session's `last_renewed_at` is unchanged; no new row exists.
- `TestRefreshBrowserSession_IncrementFails`: a used token outside the window, with `ALTER TABLE users ADD CONSTRAINT test_refuse_tv CHECK (token_version < <current + 1>) NOT VALID`; the call returns an error and `token_version` is unchanged.

Update the existing `ConsumeRefreshToken` tests in `internal/store/auth_test.go` for the `sessionID` parameter now. In Task 5, when `ConsumeRefreshToken` is removed, move each to its replacement. The mapping, per existing test (check the list against `grep -n "func TestConsumeRefreshToken" internal/store/auth_test.go` and extend it the same way for any test not listed):

| Existing test | Invariant it protects | Replacement |
|---|---|---|
| `TestConsumeRefreshToken_InsertFails` (a replacement violating the users foreign key, SQLSTATE 23503) | an insert failure leaves the old token unused and stores no replacement | `TestRefreshBrowserSession_InsertFails` (the failure comes from a test constraint, SQLSTATE 23514; the user ID is no longer a parameter, so the foreign-key route cannot be reached) |
| `TestConsumeRefreshToken_UnknownToken` (line 272) | a token without a row consumes nothing | `TestRefreshBrowserSession_UnknownToken` |
| `TestConsumeRefreshToken_Sequential` (line 199) | the replacement belongs to the user, carries the stored version and is unused; a second consume of the same token stores no second candidate row; the first link stays as it was | `TestRefreshBrowserSession_Rotates` asserts all of these, with the second call now returning `RefreshGrace` (inside the window) and storing nothing, and the replacement also carrying the session ID |
| `TestConsumeRefreshToken_ConcurrentUse` (line 289) | with one consume blocked on a lock, exactly one consume wins and the loser's candidate row is absent afterwards | `TestRefreshBrowserSession_ConcurrentSameToken`, made deterministic: the test transaction holds the session lock; start call A and wait until one backend waits on the lock; start call B and wait until two do; commit. `db.WaitForLockWait` (`internal/testutil/lockwait.go:31`) returns as soon as any matching statement waits, so it cannot show that B is waiting: add `func (tdb *TestDB) WaitForLockWaiters(t *testing.T, ctx context.Context, queryName string, n int, finished ...<-chan struct{})` beside it in `internal/testutil/lockwait.go`, which polls the same `pg_stat_activity` query until at least `n` distinct backends wait, within the same deadline, and fails the test if any `finished` channel closes first (an operation that finished never waited). Give it a test of its own in `internal/testutil`. Then: assert one `RefreshRotated`, one `RefreshGrace` returning the winner's `NewJTI`, one replacement row, and the loser's `NewJTI` absent. Bound both calls with a context deadline and roll the test transaction back on failure |

If a test's invariant cannot be expressed against `RefreshBrowserSession`, stop and ask Sam; never delete a test because it fails.

**Commands:** `go test ./internal/store -run 'TestBrowserSession|TestCreateBrowserSession|TestRefreshBrowserSession|TestRefreshToken' -count=1`.

---

## Task 3: Store — DBSC operations

Shipped in commit 2. Choices the spec left open: an unknown session answers `DBSCSessionEnded` from `IssueDBSCRefreshChallenge` and `RenewDBSCSession`, `false` from `OfferDBSCRegistration` and `nil` from `EndBrowserSession`; a second concurrent registration with the same challenge answers `DBSCAlreadyRegistered`, because the registered check comes before the challenge is consumed (both are 400 in Task 8).

**Files:**
- Modify: `internal/store/browser_session.go`, `internal/store/queries/browser_sessions.sql`
- Test: `internal/store/browser_session_test.go`

**Queries** (add):

```sql
-- name: CreateDBSCChallenge :exec
INSERT INTO dbsc_challenges (challenge_hash, session_id, purpose, created_at, expires_at)
VALUES (@challenge_hash, @session_id, @purpose, @now, @expires_at);

-- name: GetUsableDBSCChallengeSession :one
SELECT session_id FROM dbsc_challenges
WHERE challenge_hash = @challenge_hash AND purpose = @purpose
  AND used_at IS NULL AND expires_at > @now;

-- name: UseDBSCChallengeForSession :one
UPDATE dbsc_challenges SET used_at = @now
WHERE challenge_hash = @challenge_hash AND purpose = @purpose AND session_id = @session_id
  AND used_at IS NULL AND expires_at > @now
RETURNING session_id;

-- name: DBSCChallengeCreatedSince :one
SELECT EXISTS (
    SELECT 1 FROM dbsc_challenges
    WHERE session_id = @session_id AND purpose = @purpose AND created_at > @since
) AS created;

-- name: TrimDBSCRefreshChallenges :exec
DELETE FROM dbsc_challenges
WHERE session_id = @session_id AND purpose = 'refresh' AND used_at IS NULL
  AND challenge_hash NOT IN (
    SELECT challenge_hash FROM dbsc_challenges
    WHERE session_id = @session_id AND purpose = 'refresh' AND used_at IS NULL
    ORDER BY created_at DESC LIMIT 5);

-- name: SetBrowserSessionDBSCKey :exec
UPDATE browser_sessions
SET dbsc_public_key = @public_key, dbsc_alg = @alg, dbsc_registered_at = @now, dbsc_confirmed_at = NULL
WHERE id = @id;

-- name: ConfirmBrowserSessionDBSC :exec
UPDATE browser_sessions SET dbsc_confirmed_at = @now WHERE id = @id AND dbsc_confirmed_at IS NULL;
```

**Methods.** `challengeHash` is `sha256.Sum256([]byte(challenge))`. Every method runs in one `withBypassTx`. Locking contract, per method (the method descriptions below are authoritative):

| Method | Lock |
|---|---|
| `LoadDBSCKey` | none: a read; `RenewDBSCSession` re-checks under the lock |
| `OfferDBSCRegistration`, `IssueDBSCRefreshChallenge`, `RenewDBSCSession`, `EndBrowserSession` | `LockBrowserSession` before any other statement |
| `RegisterDBSCKey` | one read without a lock (`GetUsableDBSCChallengeSession`, to learn which session to lock), then `LockBrowserSession` before any write |

No method writes a challenge or a refresh token of a session before holding that session's lock.

```go
// SessionLive reports whether a locked session row may still be used at now.
func sessionLive(s generated.BrowserSession, now time.Time) bool {
	return !s.EndedAt.Valid && s.IdleExpiresAt.After(now)
}

// OfferDBSCRegistration stores a registration challenge for the session when it
// is live, eligible and no registration challenge was created for it within
// minInterval. Eligible: never registered, or registered, unconfirmed and
// registered at least lapse ago. Returns false, nil when nothing was offered.
func (s *Store) OfferDBSCRegistration(ctx context.Context, sessionID uuid.UUID, challenge string, now time.Time, ttl, minInterval, lapse time.Duration) (bool, error)

// RegisterDBSCKey consumes a registration challenge and stores the key on the
// session it was issued to.
func (s *Store) RegisterDBSCKey(ctx context.Context, p RegisterDBSCKeyParams) (*DBSCRegistration, error)

type RegisterDBSCKeyParams struct {
	Challenge     string
	PublicKeyJWK  []byte // the proof's jwk header, re-encoded as JSON
	Alg           string // "ES256" or "RS256"
	Now           time.Time
	Lapse         time.Duration
	NextChallenge string        // first refresh challenge, sent in advance
	NextTTL       time.Duration
}

type DBSCRegistration struct {
	Refused   DBSCRefusal     // DBSCAccepted on success
	SessionID uuid.UUID
	User      generated.User  // for the new access token
}
```

```go
// DBSCRefusal is the result of a DBSC store operation: DBSCAccepted, or why the
// operation did not do what was asked. Only DBSCSessionEnded can come with a
// committed change: when the call itself found the user disabled or at another
// token_version, it ended the session (reason "user_state") and retired its
// refresh tokens before returning. Every other refusal committed nothing.
type DBSCRefusal int

const (
	DBSCAccepted             DBSCRefusal = iota
	DBSCChallengeInvalid                 // unknown, used, expired, wrong purpose or another session's
	DBSCSessionEnded                     // ended, idle-expired, or ended by this call (see above)
	DBSCSessionNotRegistered             // refresh for a session with no key
	DBSCAlreadyRegistered                // registration for a session registered and not lapsed
	DBSCKeyChanged                       // the key was replaced after the caller loaded it
)
```

Tests assert the committed state for every refusal: nothing changed, except the `user_state` end.

Interval boundaries, used by both registration methods: a registered, unconfirmed session is **lapsed** when `dbsc_registered_at <= now - lapse` (exactly `lapse` ago counts as lapsed). An offer is **throttled** when a registration challenge exists with `created_at > now - minInterval` (one created exactly `minInterval` ago does not throttle).

`OfferDBSCRegistration` order: lock the session; not live → false; registered and (confirmed, or not lapsed) → false; `DBSCChallengeCreatedSince(purpose 'registration', since = now - minInterval)` true → false; otherwise insert the challenge (`expires_at = now + ttl`) → true.

`RegisterDBSCKey` order: `GetUsableDBSCChallengeSession(purpose 'registration', Now)` → no row (unknown, used, expired or refresh-purpose): `DBSCChallengeInvalid`. This check comes first, so a challenge presented a second time is `DBSCChallengeInvalid` whatever the session's state. Lock that session. Not live → `DBSCSessionEnded`. Registered and (confirmed, or not lapsed) → `DBSCAlreadyRegistered`. User disabled or `token_version` differs from the session's → end the session (`end_reason 'user_state'`), retire its refresh tokens, `DBSCSessionEnded`. `UseDBSCChallengeForSession(purpose 'registration')` → no row (used by a concurrent registration after the first check) → `DBSCChallengeInvalid`. Otherwise `SetBrowserSessionDBSCKey`, store `NextChallenge` (purpose `refresh`, `NextTTL`), return the session ID and user.

Lock order: every method takes the session row's lock before it writes a challenge or a refresh token of that session, so two DBSC transactions never wait on each other's locks in opposite order.

```go
// DBSCSessionKey is what the refresh endpoint needs about a session before it
// verifies a proof. It hides the generated nullable types (sql.NullTime,
// sql.NullString, and the nullable jsonb type sqlc generates for
// dbsc_public_key) from the API package.
type DBSCSessionKey struct {
	SessionID    uuid.UUID
	CreatedAt    time.Time
	Live         bool      // not ended and idle_expires_at after now
	Registered   bool      // a key is stored
	PublicKeyJWK []byte    // nil when not registered
	Alg          string    // "" when not registered
	RegisteredAt time.Time // zero when not registered
}

// LoadDBSCKey returns the session's key state at now, without a lock, or
// (nil, nil) when no session has that ID. The caller verifies the proof, then
// calls RenewDBSCSession with RegisteredAt, so a key replaced in between is
// detected under the lock.
func (s *Store) LoadDBSCKey(ctx context.Context, sessionID uuid.UUID, now time.Time) (*DBSCSessionKey, error)

// IssueDBSCRefreshChallenge stores a refresh challenge for a live, registered
// session and keeps at most five unused ones.
func (s *Store) IssueDBSCRefreshChallenge(ctx context.Context, sessionID uuid.UUID, challenge string, now time.Time, ttl time.Duration) (DBSCRefusal, error)

// RenewDBSCSession consumes a refresh challenge and renews the session; at the
// first renewal it also confirms the session and retires its refresh tokens.
func (s *Store) RenewDBSCSession(ctx context.Context, p RenewDBSCParams) (*DBSCRenewal, error)

type RenewDBSCParams struct {
	SessionID        uuid.UUID
	Challenge        string    // the proof's jti
	KeyRegisteredAt  time.Time // dbsc_registered_at seen by LoadDBSCKey
	Now              time.Time
	IdleTTL          time.Duration
	NextChallenge    string
	NextTTL          time.Duration
}

type DBSCRenewal struct {
	Refused        DBSCRefusal
	ConfirmedNow   bool
	User           generated.User
}

// EndBrowserSession ends a session and retires its refresh tokens. Ending an
// ended session changes nothing and is not an error.
func (s *Store) EndBrowserSession(ctx context.Context, sessionID uuid.UUID, reason string, now time.Time) error
```

`RenewDBSCSession` order, under the session lock: not live → `DBSCSessionEnded`. Not registered → `DBSCSessionNotRegistered`. `dbsc_registered_at != KeyRegisteredAt` → `DBSCKeyChanged`. User disabled or `token_version` differs → end (`'user_state'`), retire tokens, `DBSCSessionEnded`. `UseDBSCChallengeForSession(purpose 'refresh', SessionID)` → no row (unknown, used, expired, or issued to another session) → `DBSCChallengeInvalid`, before any other write. Then: if `dbsc_confirmed_at` is null, `ConfirmBrowserSessionDBSC` and `RetireSessionRefreshTokens` (`ConfirmedNow=true`); `RenewBrowserSession(Now, Now+IdleTTL)`; store `NextChallenge`; `TrimDBSCRefreshChallenges`.

Ordering matters: the challenge is consumed only after the session checks pass, so a refused session does not burn a challenge, and a challenge refusal ends nothing. Matching `session_id` inside the `UPDATE` means a proof for another session's challenge leaves that challenge unused.

**Tests** (`internal/store/browser_session_test.go`):

- Offer: first offer stores a hashed challenge (the row's `challenge_hash` equals `sha256(challenge)`, the plain value is nowhere in the table); registered-and-confirmed → false; ended or idle-expired session → false. Boundary cases, each with its **own fresh session** and the same reference time `t0` (a successful offer stores a challenge, so reusing a session would make the next case measure from that offer instead of `t0`): a first offer at `t0`, then a second offer at `t0 + minInterval - 1µs` → false; at exactly `t0 + minInterval` → true; at `t0 + minInterval + 1µs` → true. A session registered (unconfirmed) at `t0`, offered at `t0 + lapse - 1µs` → false; at exactly `t0 + lapse` → true; at `t0 + lapse + 1µs` → true.
- Register, each case with its own fixture: accepted path stores key, alg, `registered_at`, the advance refresh challenge; the same challenge presented again after success → `DBSCChallengeInvalid`; expired challenge → `DBSCChallengeInvalid`; refresh-purpose challenge presented for registration → `DBSCChallengeInvalid`; ended session → `DBSCSessionEnded`; already registered (a second, unused registration challenge inserted directly for a registered, unlapsed session) → `DBSCAlreadyRegistered`; lapsed re-registration replaces the key and clears `dbsc_confirmed_at`; disabled user ends the session and retires tokens.
- `LoadDBSCKey`: unknown ID → `(nil, nil)`; unregistered, registered, ended and idle-expired sessions report `Live`, `Registered`, key, alg and `RegisteredAt` correctly.
- Renew: first renewal confirms (`ConfirmedNow`, every unused refresh token of the session now used with `replaced_by_jti = jti`, other sessions' tokens untouched), second does not; challenge single-use; another session's challenge → `DBSCChallengeInvalid` and that challenge stays unused; key changed; token_version changed → ended with reason `user_state`; idle-expired → ended; at most five unused refresh challenges remain after six issues.
- `TestRenewDBSCSession_WaitsForSessionLock`: lock the session in a test transaction, start a renewal, confirm it waits, end the session in the test transaction and commit; the renewal returns `DBSCSessionEnded` and did not confirm (the race the prototype could not delay: a signed confirmation being verified when a sign-in ends the session).
- End: ends once (`ended_at` unchanged by a second call), retires tokens, records the reason.

**Commands:** while working, `go test ./internal/store -run 'TestBrowserSession|TestOfferDBSC|TestRegisterDBSC|TestLoadDBSCKey|TestIssueDBSCRefreshChallenge|TestRenewDBSC|TestEndBrowserSession|TestRefreshBrowserSession' -count=1`; before the commit, V2. Add direct tests for `IssueDBSCRefreshChallenge` (live registered session → accepted and stored; ended → `DBSCSessionEnded`; unregistered → `DBSCSessionNotRegistered`; the five-challenge cap).

Registered sessions in these tests are created through `OfferDBSCRegistration` and `RegisterDBSCKey` with a real P-256 public JWK (generate one with `ecdsa.GenerateKey` and encode `x`, `y` base64url), not through `markSessionConfirmed`, except where a test only needs the confirmed state.

---

## Task 4: Access token `sid`; sign-in creates the session

Shipped in commit 1.

**Files:**
- Modify: `internal/auth/jwt.go` (`AccessClaims`, `IssueAccessToken`), `internal/auth/jwt_test.go`
- Modify: `internal/api/auth_mfa.go` (`issueFullAuthTokens`, line 488), `internal/api/auth.go` (`authCookies`, `signRefreshCookies`)
- Create: `internal/api/browser_session.go` (constants above, cookie helpers)
- Modify: every caller of `auth.IssueAccessToken` (about 80, almost all tests; `grep -rn "IssueAccessToken(" --include=*.go internal cmd`)

**JWT.** Add to `AccessClaims`:

```go
	// SessionID names the browser session the token belongs to, or uuid.Nil for
	// a token issued outside a browser session. Omitted from the JWT when Nil.
	SessionID uuid.UUID `json:"sid,omitzero"`
```

Change the signature to `IssueAccessToken(secret []byte, userID uuid.UUID, tokenVersion int, sessionID uuid.UUID, ttl time.Duration)`. Update every caller; tests that do not care about sessions pass `uuid.Nil`. Tests in `jwt_test.go`: a token with a session ID round-trips it; a token with `uuid.Nil` has no `sid` key in its payload (decode the middle segment and check the map); a token without `sid` parses with `SessionID == uuid.Nil`.

**Cookies.** In `internal/api/browser_session.go`, split `authCookies` into `accessCookie(token string, ttl time.Duration, secure bool) string`, `refreshCookie(token string, secure bool) string` and `clearRefreshCookie(secure bool) string`, built from the same `http.Cookie` literals now in `authCookies` and `clearAuthCookies` (`internal/api/auth.go:51` and `:74`; keep their `//nolint:gosec // G124` comments). `authCookies(access, refresh, secure)` stays, calling the new helpers with `accessTokenTTL`, so its callers do not change. Add `dbscCookieAttributes(secure bool) string`, returning `Path=/; HttpOnly; SameSite=Lax` plus `; Secure` when secure; the access cookie and this string must describe the same cookie (test it by parsing `accessCookie(...)` with `http.ParseSetCookie` and comparing path, HttpOnly, SameSite and Secure).

**Sign-in.** `issueFullAuthTokens` (`auth_mfa.go:488`): generate `sessionID := uuid.New()`, issue the access token with it, call `srv.store.CreateBrowserSession` (replacing `CreateRefreshToken`) with `Now: time.Now()`, `IdleTTL: sessionIdleTTL`, the refresh JTI and its expiry. `signRefreshCookies` gains a `sessionID uuid.UUID` parameter and passes it to `IssueAccessToken`.

**Tests** (`internal/api/auth_test.go`): after `doLogin`, the access cookie's claims carry a `sid` naming an existing `browser_sessions` row for the user, and the refresh token row has that `session_id`. Same for one MFA completion (`mfaVerifyHandler`) and for provider sign-in: extend `TestProviderSignIn_NoStepsIssuesFullSession` (`internal/api/provider_sign_in_test.go:363`), whose shared harness covers GitHub, Google and OIDC. Also a refresh through `/auth/refresh` keeps the session: the rotated access token's `sid` equals the first one's, and the replacement row has the same `session_id` (this works in commit 1 because `ConsumeRefreshToken` copies the session ID, Task 2).

**Commands:** the commit-1 verification in the execution table (it includes `./internal/retention`, `TestProviderSignIn`, `TestDisabled` and `TestOpenAPISpec`), plus `go vet ./...`. Then make commit 1 (Tasks 1, 2 and 4).

---

## Task 5: `/auth/refresh` on the session model

Shipped in commit 3. The store-error log record names `user_id` from the verified refresh token, as the test it replaced required; `ctx` is enriched only for `RefreshRotated` and `RefreshGrace`.

**Files:**
- Modify: `internal/api/auth.go` (`refreshHandler`, `refreshUsedToken`, `refreshGrace`, `issueRefreshPair`, lines 573–756)
- Modify: `internal/secure/events.go` (new event type), `internal/secure/events_test.go`
- Modify: `internal/store/auth.go` (remove `ConsumeRefreshToken`), `internal/store/auth_test.go` (its tests move, per the mapping in Task 2)
- Modify: `internal/api/disabled_account_test.go:169`. `TestRefreshGrace_RefusesDisabledAccount` creates a disabled user, then uses `ConsumeRefreshToken` to build a used token with an unused replacement. `RefreshBrowserSession` refuses a disabled user and cannot build that state, so replace the `ConsumeRefreshToken` call with the package's raw-SQL fixture: mark token A used inside the grace window (`used_at = now`) with `replaced_by_jti` pointing at a new unused token B in the same session, both at the user's current `token_version`. Before the request, read the rows back and assert the fixture: A used with `used_at` inside the grace window and `replaced_by_jti = B`, B unused, both in the same session, both at the user's current `token_version`, the user disabled. Keep the existing assertions (401, no auth cookies) and add the discriminating one the neighbouring test uses (`internal/api/disabled_account_test.go:145–155`): an `auth.login_failed` event for the user with reason `account disabled`, read with `flushAndQueryEvents`. Without it, any other 401 refusal would also pass.
- Test: `internal/api/auth_test.go`

**New security event:** `EventAuthClosedSessionRefresh = "auth.closed_session_refresh"`, severity `SeverityWarning`, added to the severity map and the events test list. Details: `{"session_id": ..., "confirmed": true|false}`.

**Handler.** `refreshHandler` keeps its rate limit, empty-cookie check and `ParseRefreshToken`. Then one call:

```go
res, err := srv.store.RefreshBrowserSession(ctx, store.RefreshParams{
	PresentedJTI: claims.JTI, NewJTI: uuid.New(), Now: time.Now(),
	RefreshTTL: refreshTokenTTL, Grace: gracePeriod, IdleTTL: sessionIdleTTL,
})
```

Map outcomes:

| Outcome | Response | Side effect |
|---|---|---|
| store error | 500 "internal error" | log error |
| `RefreshUnknownToken` | 401 "unknown refresh token" | — |
| `RefreshSessionClosed` | 401 "session invalidated" | `EventAuthClosedSessionRefresh` (warning) |
| `RefreshUserDisabled` | `refuseDisabledRefresh(ctx, &res.User)` | as today |
| `RefreshVersionMismatch` | 401 "session invalidated" | — |
| `RefreshRotated` | 200, cookies signed for `res.JTI`, `res.ExpiresAt`, `res.SessionID` | — |
| `RefreshGrace` | 200, cookies re-signed for `res.JTI`, `res.ExpiresAt`, `res.SessionID` | — |
| `RefreshGraceUnusable` | 401 "refresh token invalid" | — |
| `RefreshReuseDetected` | 401 "refresh token already used" | `EventAuthTokenReuseDetected` (critical), as today |

Signing happens after the transaction committed. A signing failure (HS256 with an in-memory secret; only a programming error) answers 500; the rotation is then committed without cookies, and the user signs in again. This reverses today's "sign before consume" order, which existed so that a consume was never confirmed without cookies; the lock-holding transaction cannot call the signer without the store knowing about JWTs. State this in the handler's doc comment.

Remove `refreshUsedToken`, `refreshGrace` and `issueRefreshPair`, and `Store.ConsumeRefreshToken` with `errRefreshTokenNotConsumable`; their decisions now live in `RefreshBrowserSession`. Keep `refuseDisabledRefresh` and `signRefreshCookies`.

**Tests** (`internal/api/auth_test.go`): the existing refresh tests (`TestRefreshRotates` at line 672 through `TestRefreshTheftDetection` at 1507) must keep passing with their assertions unchanged where the behaviour is unchanged. `insertUsedChainLink` (line 1246) was already changed in commit 1 to reuse the existing token's session (Task 1 inventory). Existing tests that depend on how the old code interleaved, mapped one by one:

| Existing test | What it holds today | Under this task |
|---|---|---|
| `TestRefreshLosesConsumeRace_TakesGracePath` (line 1346) | a request that read the token unused and lost the consume takes the grace path | lock the **session** row in the test transaction (`refreshBehindLock` takes the lock query and the query to wait on as parameters), consume the token in that transaction, commit; the waiting request sees it used inside the window → grace answer, as today |
| `TestRefreshLosesConsumeRace_ReplacementUsed` (line 1382) | the same, with the replacement already used → 401 | same technique; 401 "refresh token invalid", as today |
| `TestRefreshConsumeFails_NoCookies` (line 1445) | a database error during the consume answers 500 with no cookies and one ERROR log record | the old technique (lock the user row, delete the user) would now deadlock with the session lock, because deleting the user cascades to its session. Use `ALTER TABLE refresh_tokens ADD CONSTRAINT test_refuse_insert CHECK (false) NOT VALID` before the refresh instead: 500, no cookies, the user's set of refresh-token JTIs identical before and after (`userRefreshJTIs`), the original token still present and unused, and exactly one ERROR record whose message starts with `refresh` and whose error names `test_refuse_insert`. The old assertion that the user has no refresh-token rows belonged to the deleted-user fixture and goes with it |

Their observable outcomes must not change. If one cannot be expressed this way, stop and ask Sam.

Add:

- `TestRefresh_ConfirmedSession_401WithEventNoRevocation`: confirm the session through the store (`RenewDBSCSession` with a registration created through the store), present the old refresh cookie → 401; `token_version` unchanged; the user's other session (a second login) still refreshes; one `auth.closed_session_refresh` event with `confirmed: true` (build the server with a real `secure.EventWriter` as `newMFAServerWithEvents` does, `internal/api/auth_mfa_test.go:2498`, and read the stored events back; no fake writer).
- `TestRefresh_EndedSession_401WithEvent`: end the session with the store's `EndBrowserSession` (Task 3; logout itself changes in Task 7), present its refresh token → 401, event with `confirmed: false`, `token_version` unchanged.
- `TestRefresh_ReuseIncrementFails_500`: a used token presented outside the window with the `test_refuse_tv` constraint of Task 2 → 500, no `auth.token_reuse_detected` event, `token_version` unchanged (the intended change Task 2 describes).
- `TestRefresh_GraceVersionMismatchDetail`: the grace path with a changed `token_version` still answers 401 with detail "session invalidated" (the existing `TestRefreshGraceWindow_VersionMismatch` checks only status and cookies; this pins the detail).

**Commands:** the commit-3 verification in the execution table.

---

## Task 6: DBSC proof verification

Shipped in commit 5. Beyond the spec: the RSA private member `oth` is refused with the other private members, a non-string `aud` is refused, and the header's `jwk` member is matched by its exact name (Go's JSON struct decoding would match `JWK` too).

**Files:**
- Create: `internal/auth/dbsc.go`, `internal/auth/dbsc_test.go`

Move the verification logic of `dev/prototypes/dbsc/proof.go` into package `auth`, with these changes: no `wantAud` parameter and no aud handling beyond refusing a present `aud` that does not equal the expected registration or refresh URL (Chrome 158 sends none; a browser with `DeviceBoundSessionsIncludeAudienceClaim` on would send the endpoint URL, so accept it when equal to the absolute URL built from `EXTERNAL_URL` and the path, and refuse it otherwise); no `decodeJWT` export; `typ` must be `dbsc+jwt`; the refresh verifier takes the stored algorithm and refuses a token whose `alg` differs.

```go
// DBSCProof is a verified DBSC proof.
type DBSCProof struct {
	JTI string           // the challenge the browser signed
	Alg string           // "ES256" or "RS256"
	JWK json.RawMessage  // registration only: the public key, as sent
}

// VerifyDBSCRegistration verifies a registration proof with the key in its own
// jwk header. audience is the registration endpoint's absolute URL.
func VerifyDBSCRegistration(token, audience string) (*DBSCProof, error)

// VerifyDBSCRefresh verifies a refresh proof against the session's stored key.
func VerifyDBSCRefresh(token string, storedJWK []byte, storedAlg, audience string) (*DBSCProof, error)
```

`publicKeyFromJWK` as in the prototype: EC requires `crv` `P-256`, 32-byte `x` and `y`, `ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)`; RSA requires at least 2048 bits and `e` between 3 and 2^31−1 (the prototype did not bound `e`; add it). Refuse a JWK that carries a private member (`d`, `p`, `q`, `dp`, `dq`, `qi`). Parse with `jwt.Parse(token, keyFunc, jwt.WithValidMethods([]string{"ES256", "RS256"}))`; the key type must match the method (golang-jwt refuses an EC key for RS256). Refuse an empty or non-string `jti`, and a token longer than 8 KiB before parsing.

**Tests** (`internal/auth/dbsc_test.go`; port `dev/prototypes/dbsc/proof_test.go` and add): ES256 and RS256 registration accepted; refresh accepted with the stored key; refused: wrong `typ`, `alg: none`, HS256, alg/key mismatch (ES256 header with RSA key and the reverse), alg differing from the stored alg, tampered payload, another key's signature, no `jwk` on registration, P-384 key, RSA 1024-bit key, RSA `e = 1`, JWK with `d`, missing `jti`, `aud` present and wrong, `aud` present and right (accepted), 9 KiB token. Sign test proofs with `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` and `rsa.GenerateKey(rand.Reader, 2048)` through golang-jwt, with header `{"typ":"dbsc+jwt","jwk":...}` as Chrome sends it (results Q2). Put the signing helper in `internal/auth/dbsc_testhelpers_test.go` and a copy for package `api` tests in Task 8 (test helpers cannot cross packages; if both grow beyond 40 lines, move them to `internal/testutil/dbsc.go` instead).

**Commands:** `go test ./internal/auth -run 'TestDBSC|TestVerifyDBSC' -count=1`.

**Review group C** (Tasks 6, 8, 9, 10) is reviewed after Task 10.

---

## Task 7: Sign-in ends the earlier session; logout ends the session

Shipped in commit 4, with changes from the group B review:
- **Cross-site starts.** A provider start whose `Sec-Fetch-Site` is present and is neither `same-origin` nor `none`, and that carries an unexpired access token naming a session (the session row is not read), ends nothing and redirects to the app. `SameSite=Lax` sends the access cookie on cross-site top-level GETs, so without this check any site could sign a user out by linking to a start route. A cross-site start with no usable session cookie (an SSO portal link, for example) proceeds as before.
- **A start that ends a session** clears the auth cookies in its redirect.
- **OIDC.** The OIDC start ends the session only after the provider configuration is built.
- **Logout** ends both sessions when the access cookie and the refresh cookie name different ones.

**Files:**
- Modify: `internal/api/auth.go` (`loginInput`, `issueSignInTokens`, `logoutInput`, `logoutHandler`, `changePasswordHandler`), `internal/api/auth_mfa.go` (`mfaVerifyInput`, `issueFullAuthTokens`, `clearEnrollmentPending` and the two confirm handlers that call it at lines 873 and 1046), `internal/api/oauth_helpers.go` (`finishProviderSignIn`), the provider sign-in start handlers `githubInitHandler` (`internal/api/oauth_github.go:29`), `googleInitHandler` (`internal/api/oauth_google.go:25`) and `oidcLoginHandler` (`internal/api/oauth_oidc.go:203`)
- Modify: `internal/api/browser_session.go` (the helper below)
- Modify: `internal/store/auth.go` (remove `CreateRefreshToken` and `MarkRefreshTokenUsed` once this task leaves them without a production caller; confirm with `grep -rn "\.CreateRefreshToken(\|\.MarkRefreshTokenUsed(" --include=*.go internal cmd | grep -v _test`)
- Modify: tests that call them: `TestRefreshTokenCRUD` and `TestDeleteExpiredRefreshTokens` (`internal/store/auth_test.go:128` and `:541`) and `storedRefreshToken` (`internal/api/disabled_account_test.go:58`). Rebuild their fixtures with `CreateBrowserSession` or the raw-SQL helpers (fixture rules in Task 1). `TestDeleteExpiredRefreshTokens` tests `DeleteExpiredRefreshTokens`, which stays: keep all its assertions. `TestRefreshTokenCRUD` splits by subject: its create-and-read assertions become a `GetRefreshToken` read after `CreateBrowserSession` (fields, session ID, unused); its assertion that a used token records a distinct replacement (`internal/store/auth_test.go:161–179`) is already covered by `TestRefreshBrowserSession_Rotates` (check that it asserts `replaced_by_jti = NewJTI` and add it if not); retirement with `replaced_by_jti = jti` is tested by the `EndBrowserSession` tests of Task 3. Do not move the distinct-replacement assertion onto `EndBrowserSession`, which records the token itself as its replacement.
- Test: `internal/api/browser_session_test.go` (new), `internal/api/auth_test.go`

**Helper:**

```go
// endSessionNamedByAccessCookie ends the browser session named by the sid claim
// of rawAccessToken, if the token parses and names one. A missing, expired or
// unparseable token, or one without sid, ends nothing. reason is recorded on
// the session row.
func (srv *Server) endSessionNamedByAccessCookie(ctx context.Context, rawAccessToken, reason string) error
```

A store error is returned; callers answer 500, because a sign-in that cannot end the earlier session would leave it able to overwrite the new cookie.

**Call sites:**

- `loginInput` gains `AccessToken string \`cookie:"access_token"\``. `issueSignInTokens` gains a `priorAccessToken string` parameter: in the pending branch it ends the named session (`reason "sign_in"`) before issuing the pending token; in the full branch it passes the value to `issueFullAuthTokens`.
- `func (srv *Server) issueFullAuthTokens(ctx context.Context, user *generated.User, priorAccessToken string) ([]string, error)` ends the named session first. `issueSignInTokens` becomes `func (srv *Server) issueSignInTokens(ctx context.Context, user *generated.User, actorEmail string, pending, methods []string, priorAccessToken string) ([]string, error)`, and `clearEnrollmentPending` becomes `func (srv *Server) clearEnrollmentPending(ctx context.Context, claims *auth.PendingClaims, priorAccessToken string) ([]string, error)`. Callers: `issueSignInTokens`; `mfaVerifyHandler`; `changePasswordHandler` (restricted mode); and `clearEnrollmentPending`, which gains the same parameter, from its two callers. Input structs: add `AccessToken string \`cookie:"access_token"\`` to `loginInput`, `mfaVerifyInput` and `logoutInput` only. `changePasswordInput`, `mfaTOTPConfirmInput` (`auth_mfa.go:765`) and `mfaEmailOTPConfirmInput` (`auth_mfa.go:966`) already have an `AccessToken` field: reuse it, do not add a second one.
- `finishProviderSignIn` reads the cookie with `r.Cookie("access_token")` (empty string when absent) and passes the value to `issueSignInTokens`. Do not add a helper named `cookieValue`: a test helper of that name already exists in package `api` (`internal/api/auth_test.go:36`).
- The new cookie fields change the served OpenAPI document: regenerate `openapi.json` and `schema.d.ts` in this commit ("Generated OpenAPI artifacts" in the rules).
- The three provider start handlers end the named session before redirecting to the provider. Do not touch the OIDC account-link handlers `oidcLinkInitHandler` (`oauth_oidc.go:265`) or `oidcLinkCallbackHandler` (`:291`): linking keeps the session.
- `logoutHandler`: `logoutInput` gains `AccessToken`. Identify the session from the access token's `sid` (parse with `auth.ParseAccessToken`; on failure fall back to the refresh token's row: `GetRefreshToken(claims.JTI).SessionID`). If one is found, `EndBrowserSession(reason "logout")` before responding; a store error answers 500 without clearing cookies, so the user is not shown as signed out while the session can still renew. With neither cookie, clear cookies as today. Remove the direct `MarkRefreshTokenUsed` call: `EndBrowserSession` retires the tokens.

**Tests** (`internal/api/browser_session_test.go`):

- `TestLogin_EndsSessionNamedByAccessCookie`: login as user A, then login as user B sending A's access cookie → A's session ended with reason `sign_in`, A's refresh tokens used.
- `TestLogin_PendingStepEndsEarlierSession`: as above, with B having MFA (pending branch).
- `TestLogin_FailedPasswordKeepsSession`: wrong password with A's cookie → A's session live.
- `TestMFAVerify_EndsSessionNamedByAccessCookie`: an access cookie of session S arriving at `/auth/mfa/verify` → S ended.
- `TestProviderStart_EndsSessionNamedByAccessCookie`: table-driven over the three providers of the shared provider harness (`internal/api/provider_sign_in_test.go:55–100`: GitHub, Google, OIDC). For each: sign in as A, send A's access cookie to the provider's start route → 302 to the provider; immediately after the start response, before any callback, A's session is ended with reason `sign_in` and its refresh tokens are retired.
- `TestLogout_EndsSessionFromAccessCookie`, `_FromRefreshCookie` (access cookie absent), `_NoCookies` (200, cookies cleared), `_StoreErrorKeepsCookies` (the `test_refuse_end` constraint from "Rules for every task": 500, no `Set-Cookie` clearing the auth cookies).
- `TestLogout_ThenRefresh_401WithEvent`: log out, then present the logged-out refresh token after the grace window (move `used_at` back with SQL) → 401 with an `auth.closed_session_refresh` event (`confirmed: false`), `token_version` unchanged. Today a logged-out token presented later counts as theft and revokes every session of the user; the design spike chose a security event without revocation for closed sessions.

**Commands:** V4 (execution table), which includes the TOTP, email-OTP and enrollment confirmation tests whose handlers change, and the store package for the removed methods.

**Group B ends here (Tasks 3, 5, 7):** batch review (3 rounds minimum) before commit 4.

---

## Task 8: Registration offer and registration endpoint

Shipped in commit 6. The proof-signing helper is copied into package `api` (`dbsc_testhelpers_test.go`) rather than moved to `internal/testutil`: each copy's helper code is about 30 lines. A store refusal (400) is not logged; proof failures (warning) and store errors or the deadline (error) are.

**Files:**
- Create: `internal/api/dbsc.go` (handlers and wire formats), `internal/api/dbsc_test.go`, `internal/api/dbsc_testhelpers_test.go`
- Modify: `internal/api/server.go` (`Server` gains `dbscDeadline time.Duration`, set to `dbscRequestDeadline` in `NewServer`; both DBSC handlers read the field, so a test can shorten it)
- Modify: `internal/api/auth.go` (`meOutput` gains a header field; `meHandler`), `internal/config/config.go` (Task 10 adds the switch; until then `srv.dbscActive()` returns `srv.cfg.CookieSecure`)

**Wire formats** (exact, from results Q2):

```go
const (
	dbscRegisterPath = "/api/v1/auth/dbsc/register"
	dbscRefreshPath  = "/api/v1/auth/dbsc/refresh"
)

// registrationHeader is the Secure-Session-Registration value offering ES256
// first: Chrome takes the first algorithm its key provider supports.
func registrationHeader(challenge string) string {
	return `(ES256 RS256);path="` + dbscRegisterPath + `";challenge="` + challenge + `"`
}

// challengeHeader is the Secure-Session-Challenge value for a session.
func challengeHeader(challenge string, sessionID uuid.UUID) string {
	return `"` + challenge + `";id="` + sessionID.String() + `"`
}

// sessionInstructions is the JSON Chrome stores for the session.
func sessionInstructions(sessionID uuid.UUID, secure bool) map[string]any {
	return map[string]any{
		"session_identifier": sessionID.String(),
		"refresh_url":        dbscRefreshPath,
		"scope": map[string]any{
			"include_site": false,
			"scope_specification": []map[string]any{
				{"type": "exclude", "path": "/assets/"},
			},
		},
		"credentials": []map[string]any{
			{"type": "cookie", "name": "access_token", "attributes": dbscCookieAttributes(secure)},
		},
	}
}

// terminationInstructions ends the browser's DBSC session.
func terminationInstructions(sessionID string) map[string]any {
	return map[string]any{"session_identifier": sessionID, "continue": false}
}

// newDBSCChallenge returns 32 random bytes, base64url without padding (43 characters).
func newDBSCChallenge() (string, error)
```

**Offer** (`meHandler`): after the existing checks succeed and before returning, if `srv.dbscActive()` and `claims.SessionID != uuid.Nil`, call `OfferDBSCRegistration(ctx, claims.SessionID, challenge, time.Now(), dbscRegistrationChallengeTTL, dbscOfferInterval, dbscRegistrationLapse)`; when it returns true set `out.Registration = registrationHeader(challenge)` (`Registration string \`header:"Secure-Session-Registration"\`` on `meOutput`). A store error is logged as a warning and the response goes out without the header: `/auth/me` must not fail because of DBSC. The new response header changes the served OpenAPI document: regenerate `openapi.json` and `schema.d.ts` in this commit ("Generated OpenAPI artifacts" in the rules).

**Registration endpoint** (a plain chi handler, `func (srv *Server) dbscRegisterHandler(w http.ResponseWriter, r *http.Request)`; huma would wrap errors in problem JSON and fix the status codes, which Chrome interprets):

1. `Sec-Fetch-Site` must equal `same-origin`, else 400 (`writeProblem`).
2. `srv.rateLimiter.Allow(clientIP(r.Context()))`, else 429 with `Retry-After: 60` (temporary for Chrome).
3. `ctx, cancel := context.WithTimeout(r.Context(), srv.dbscDeadline)` followed by `defer cancel()`.
4. `auth.VerifyDBSCRegistration(r.Header.Get("Secure-Session-Response"), srv.cfg.ExternalURL+dbscRegisterPath)` (the code builds absolute URLs by concatenating `srv.cfg.ExternalURL` and a path, as `oauth_oidc.go:227` does); failure → 400 and a warning log with the error (never the token).
5. `RegisterDBSCKey` with a fresh `NextChallenge`. Store error or deadline → 503 (temporary). Any refusal → 400 (Chrome has no session yet; a persistent error ends the attempt).
6. Success: `Set-Cookie` access cookie signed with `res.SessionID` and `boundAccessTokenTTL`; `Secure-Session-Challenge: challengeHeader(next, sessionID)`; `Content-Type: application/json`, `Cache-Control: no-store`; status 200; body `sessionInstructions(sessionID, srv.cfg.CookieSecure)`. Do not touch the refresh cookie (confirmation retires it).

Never log the proof, the challenge or a cookie value.

**Tests** (`internal/api/dbsc_test.go`, through the full router `srv.Handler()` with `httptest`, so CSRF and routing are exercised once Task 10 wires them; until then mount the handler directly and switch to the router in Task 10). Helper type in `dbsc_testhelpers_test.go`:

```go
// dbscBrowser plays Chrome's side of DBSC with a software key. Every request it
// sends carries the headers Chrome sends (results Q10): Origin of the test
// server, Sec-Fetch-Site: same-origin, Sec-Fetch-Mode: no-cors,
// Sec-Fetch-Dest: empty, an empty body, and no X-Requested-By.
type dbscBrowser struct {
	key       crypto.Signer // *ecdsa.PrivateKey or *rsa.PrivateKey
	alg       string
	sessionID string
	challenge string // last Secure-Session-Challenge seen
	cookies   http.CookieJar
}
```

Cases:

- `TestMe_OffersRegistration`: COOKIE_SECURE true; `/auth/me` after login carries `Secure-Session-Registration` matching `^\(ES256 RS256\);path="/api/v1/auth/dbsc/register";challenge="[A-Za-z0-9_-]{43}"$`; a second `/auth/me` within the offer interval carries none.
- `TestMe_NoOfferWhenCookiesNotSecure`, `TestMe_NoOfferForTokenWithoutSession` (access token issued with `uuid.Nil`).
- `TestMe_OfferStoreErrorStillAnswers200` (the `test_refuse_insert` constraint: 200, the normal body, no registration header, one captured warning).
- `TestDBSCRegister_ES256` and `_RS256`: 200; body equals the instructions; the access cookie's `sid` is the session and its `Max-Age` is 600; a `Secure-Session-Challenge` names the session; the refresh cookie is not cleared; the session row has the key.
- `TestDBSCRegister_RefusesCrossSite` (`Sec-Fetch-Site: cross-site` → 400, nothing stored), `_ReusedChallenge` (400), `_BadProof` (400), `_EndedSession` (400), `_DeadlineExceeded`: set `srv.dbscDeadline` to 200 ms; hold the session row lock in a test transaction, released by a deferred rollback; send the registration with a client context of 2 s (longer than the test deadline, shorter than the 5 s production constant); require a 503 that arrives before the client context expires. An implementation that ignores the field would wait 5 s and fail. Add the same test for the refresh endpoint in Task 9 (`TestDBSCRefresh_DeadlineAnswers503`).
- `TestDBSCRegister_IgnoresAccessCookie`: register with a proof for session S while the request carries session T's access cookie → S gets the key, T does not (the prototype's overwrite race: results Q9, "finding the registration's session from `authorization` when the registration request carries another session's cookie" was untested).

**Commands:** `go test ./internal/api -run 'TestMe_|TestDBSCRegister' -count=1`.

---

## Task 9: DBSC refresh endpoint

Shipped in commit 7. `TestDBSCRefresh_DeadlineAnswers503` uses a 1 s deadline and a 3 s client context (the test registers first under the same deadline, and 200 ms risked flaking on shared Docker); it still fails for a handler that ignores the field. The `auth.dbsc_proof_invalid` event names only the session: the user is not known before the proof is accepted.

**Files:**
- Modify: `internal/api/dbsc.go`, `internal/api/dbsc_test.go`, `internal/secure/events.go`, `internal/secure/events_test.go` (`TestEventSeverityMapIsExhaustive` lists every event and compares the count with the severity map)

**New security event:** `EventAuthDBSCProofInvalid = "auth.dbsc_proof_invalid"`, `SeverityWarning`, details `{"session_id": ...}`.

**Handler** `dbscRefreshHandler(w, r)`:

1. `Sec-Fetch-Site` must equal `same-origin`, else 400.
2. Rate limit as in Task 8 (429).
3. Deadline as in Task 8; every store error or deadline → 503.
4. `sid := r.Header.Get("Sec-Secure-Session-Id")`. Not a UUID, or no such session → 200 `terminationInstructions(sid)` (Chrome deletes it). An empty header → 400.
5. `sess := LoadDBSCKey(sessionID, now)`; `nil` → termination as for an unknown session. Not `sess.Live` (ended or idle-expired) → answer termination. Live but not registered → answer termination without ending the row: the browser holds a DBSC session the server has no key for, and the server session still has its refresh token, which keeps working.
6. **Newer-session rule:** if the request carries an access cookie that parses (`auth.ParseAccessToken`, so it is unexpired), whose `sid` is another session, and that session is live with `created_at` after this session's → `EndBrowserSession(this, "sign_in")`, answer termination.
7. No `Secure-Session-Response` header → `IssueDBSCRefreshChallenge`; `DBSCSessionEnded`/`NotRegistered` → termination; otherwise 403 with `Secure-Session-Challenge: challengeHeader(c, sessionID)` and an empty body.
8. With a proof: `auth.VerifyDBSCRefresh(proof, sess.PublicKeyJWK, sess.Alg, srv.cfg.ExternalURL+dbscRefreshPath)`. Failure → write `EventAuthDBSCProofInvalid`, `EndBrowserSession(this, "invalid_proof")`, termination. (A proof that fails against the stored key can never become valid; Chrome would otherwise retry up to its five-round-trip limit.)
9. `RenewDBSCSession` with the proof's `JTI`, `sess.RegisteredAt`, a fresh next challenge:
   - `DBSCChallengeInvalid` → 403 with a fresh challenge (`IssueDBSCRefreshChallenge`). This is Chrome resending its cached proof for a used challenge (results Q5); never accept it, never terminate for it.
   - `DBSCKeyChanged` → 403 with a fresh challenge (the browser holding the replaced key fails at its next proof and is terminated by step 8).
   - `DBSCSessionEnded`, `DBSCSessionNotRegistered` → termination.
   - Accepted → 200, empty body, `Set-Cookie` access cookie (`sid`, `boundAccessTokenTTL`, `res.User.TokenVersion`), `Secure-Session-Challenge` with the next challenge, and when `ConfirmedNow`, also `clearRefreshCookie`.

Rules from the results doc that the tests below pin down. Observed in Chrome 158: an empty 200 counts as a successful refresh even without a cookie, so a refused refresh is never an empty 200 (Q8); 500 and 429 are temporary (the held request goes on without the cookie and the session stays), and so is a request that times out (Q8); 400 ends the session; termination instructions end it (Q7). Read from Chromium `main` source and not all observed: Chrome follows redirects and judges the final response; 403 makes it sign the challenge it holds; 407, 429, 5xx and network errors are temporary; other 3xx and 4xx end the session (Q7).

**Tests** (`internal/api/dbsc_test.go`, using `dbscBrowser`):

- `TestDBSCRefresh_ChallengeThenRenewal`: no proof → 403 with a challenge naming the session, empty body; signed proof → 200, empty body, new access cookie with `Max-Age` 600, next challenge present; first renewal also clears the refresh cookie (`refresh_token=; Path=/api/v1/auth; Max-Age=0`) and confirms the session.
- `TestDBSCRefresh_AdvanceChallengeOneRoundTrip`: the challenge from the registration response signs the first refresh directly → 200.
- `TestDBSCRefresh_ReplayedProof403`: resend the accepted proof → 403 with a new challenge, session still live (the prototype's replay bug, results Q5).
- `TestDBSCRefresh_RS256` (the prototype never refreshed with RS256: results, "What was not tested").
- `TestDBSCRefresh_UnknownSession`, `_EndedSession`, `_UnregisteredSession` → 200, `Content-Type: application/json`, and a body that decodes to exactly the two members `session_identifier` (the header's value) and `continue` (`false`), compared as decoded JSON, not as a string; for the unregistered session, the row stays live and its refresh token still rotates.
- `TestDBSCRefresh_InvalidSignatureTerminates`: proof signed by another key → termination, session ended with `invalid_proof`, one `auth.dbsc_proof_invalid` event.
- `TestDBSCRefresh_DisabledUser` and `_TokenVersionChanged` → termination, session ended `user_state`.
- `TestDBSCRefresh_NewerSessionCookieEndsRefreshingSession`: two sessions for the browser; refresh the older one with the newer one's access cookie → termination, older ended; refresh the newer one with the older one's cookie → normal challenge (the rule applies only to an older session).
- `TestDBSCRefresh_DeadlineAnswers503`, `TestDBSCRefresh_RateLimited429`, `TestDBSCRefresh_CrossSite400`.
- `TestDBSCRefresh_ConfirmedThenRefreshToken401`: after confirmation, `/auth/refresh` with the pre-confirmation refresh cookie → 401 with the closed-session event (ties Task 5 to Task 9).
- `TestDBSCRefresh_GraceWindowBeforeConfirmation`: a registered, unconfirmed session still rotates through `/auth/refresh` and the grace window answers a second presentation; after confirmation both stop (the prototype did not exercise the refresh-token path alongside DBSC).
- `TestDBSCRefresh_SignInDuringConfirmation`: hold the session lock in a test transaction; send a signed confirmation from a goroutine with a bounded context; wait until it blocks on the lock with `db.WaitForLockWait(t, ctx, "-- name: LockBrowserSession", finished)`; end the session in the test transaction (as a sign-in would) and commit → termination, session not confirmed, its refresh tokens retired by the end (`replaced_by_jti = jti`). Roll the test transaction back on any failure before the commit.
- `TestDBSCRefresh_LogsNoSecrets`: capture `slog` output for a refused and an accepted refresh; it contains neither the proof, the challenge nor any cookie value (testing pitfalls §11).

**Commands:** `go test ./internal/api -run 'TestDBSCRefresh|TestDBSCRegister|TestMe_' -count=1`, `go test ./internal/secure -count=1`.

---

## Task 10: Routing, CSRF exemption, configuration switch, inventories, metrics

Ships in commit 8. Task 10's own deviations: the metric is `cvertops_dbsc_requests_total` (the existing prefix); a wrapper (`countDBSCRequests`, `dbscOutcome`) counts each response exactly once from its status and headers instead of an increment in each path; `DBSC_ENABLED` is added to `docker/compose.prod.yml`, which `TestProductionAppReceivesEverySetting` requires.

Commit 8 also carries these changes from the group C review to Tasks 6, 8 and 9, which override the task texts above where they differ:

- Registration must present the session's refresh cookie: `RegisterDBSCKey` takes `RefreshJTI` and `RefreshGrace` (`gracePeriod`) and, under the session lock before the challenge is consumed, refuses (`DBSCRefreshTokenInvalid`, 400) a token that is not the session's, or that `/auth/refresh` would not honour (used longer than the grace window ago, or used inside it without an unused replacement in the session). It is a refusal only, with no reuse detection. A missing or unparseable refresh cookie is 400 before any store work.
- Registration whose access cookie names another live session created after the registering one is refused (`DBSCNewerSession`, 400). The check is in the store, under the lock, because only the challenge names the registering session.
- An invalid refresh proof terminates the browser's session and writes `auth.dbsc_proof_invalid`, but no longer ends the server session; `invalid_proof` is removed from `browser_sessions.end_reason`.
- The refresh endpoint's newer-session rule moves into `RenewDBSCSession` (`CookieSessionID`): under the lock, after the challenge is consumed, it ends the session (`sign_in`) and returns `DBSCNewerSession`, answered with termination. A replayed proof for a used challenge gets a fresh challenge and ends nothing.
- Every accepted renewal clears the refresh cookie, not only the confirming one.
- The proof audience is `EXTERNAL_URL` without a trailing `/` plus the path; an `aud` mismatch (`auth.ErrDBSCAudience`) answers 503 and ends nothing, logged as ERROR on refresh and as WARN on registration (registration proofs are self-signed, so any account holder can send one).
- RSA keys: modulus 2048 to 4096 bits, exponent exactly 65537. The stored key is the canonical JWK (`kty`, `crv`, `x`, `y` or `kty`, `n`, `e`), re-encoded from the parsed key.
- DBSC has its own limiters instead of the sign-in limiter: per IP for both endpoints (300 a minute, burst 100) and per session identifier and client IP for refresh (one per 10 s, burst 10), both 429 with `Retry-After: 60`.
- `/api/v1/admin/config` reports `dbsc_enabled`.

**Files:**
- Modify: `internal/api/server.go` (routes, near the OAuth routes at lines 275–284), `internal/api/middleware_csrf.go`, `internal/config/config.go`, `internal/config/config_test.go`, `internal/api/openapi_test.go` (`undocumentedRoutePrefixes`, line 69), `internal/api/key_scope_inventory_test.go` (around line 87), `internal/metrics/` (counter), `.env.example` and the configuration reference (find it with `grep -rln "COOKIE_SECURE" docs *.md .env.example`)

**Routes:** `apiRouter.Post("/auth/dbsc/register", srv.dbscRegisterHandler)` and `apiRouter.Post("/auth/dbsc/refresh", srv.dbscRefreshHandler)`. No `authRateLimit()` wrapper: the handlers rate-limit themselves so the 429 carries the status Chrome treats as temporary and runs after the `Sec-Fetch-Site` check.

**CSRF:** `csrfProtect` exempts exactly these two paths (compare `r.URL.Path` against `"/api/v1"+"/auth/dbsc/register"` and `.../refresh`; the API router is mounted at `/api/v1`, so check what `r.URL.Path` holds inside the sub-router with a test before relying on it). Extend the doc comment's exemption list: Chrome's DBSC requests carry the access cookie and no `X-Requested-By` (results Q10); the endpoints check `Sec-Fetch-Site` and verify proofs instead. Test: a POST to each DBSC path with an access cookie and no `X-Requested-By` reaches the handler (not 403 from CSRF); a POST to `/api/v1/auth/logout` under the same conditions still gets the CSRF 403.

**Config:** `DBSCEnabled bool \`env:"DBSC_ENABLED" envDefault:"true"\``, logged in the config summary beside `cookie_secure` (line 236). `srv.dbscActive()` returns `srv.cfg.DBSCEnabled && srv.cfg.CookieSecure`. Document in `.env.example` and the configuration reference: "DBSC (device-bound sessions in Chrome and Edge) is active when this is true and COOKIE_SECURE is true. Setting it to false stops new registrations; sessions already bound keep renewing." Add to `config_test.go`'s defaults table. Update the test fixtures of Tasks 8 and 9 that need DBSC active to set `DBSCEnabled: true` beside `CookieSecure: true` (config literals do not get `envDefault` values). Add `TestMe_OfferRequiresBothSwitches`: of the four combinations of `DBSCEnabled` and `CookieSecure`, only both true offers registration; with `DBSCEnabled` false, an already-registered session still renews through the refresh endpoint (testing pitfalls §5, §13, §15).

**Inventories:** add `"/auth/dbsc/", // browser protocol endpoints (DBSC), not a JSON API` to `undocumentedRoutePrefixes`; add both routes to `keyScopeRouteInventory` with `scopeDeny`.

**Metrics:** `cvertops_dbsc_requests_total{endpoint="register|refresh", outcome="..."}` in `internal/metrics` (the `cvertops_` prefix every existing metric uses; follow the existing counter declarations there), outcomes `accepted`, `challenge`, `terminated`, `refused`, `temporary`. A persistent fault in the refresh endpoint signs out every confirmed user as their cookies expire (design spike, "Size and risk"); this counter is how an operator sees it. Test with `prometheus/testutil.ToFloat64` in one accepted and one terminated case.

**Commands:** `go test ./internal/api -run 'TestCSRF|TestOpenAPISpec|TestKeyScopeRouteInventory|TestDBSC|TestMe_' -count=1`, `go test ./internal/config ./internal/metrics -count=1`.

**Group C ends here (Tasks 6, 8, 9, 10):** batch review (3 rounds minimum), `/security-review` on the DBSC endpoints and the session changes, implementation-log entry, commit.

---

## Task 11: Retention

Shipped in commit 9, with one change from the cutoff below: challenges use `start - 1 minute`, not `start`. A request reads the clock before it consumes its challenge, so a challenge that was unexpired by the request's clock could otherwise be deleted before the request consumes it, and the registration would get 400. An ended session is kept for at least a day and until its last refresh token expires, because logout retires tokens without shortening their expiry. Three runner tests that printed uncaptured warnings now capture and assert them, each through a logger of its own.

**Files:**
- Modify: `internal/store/queries/retention.sql`, `internal/store/retention.go` (find the `CleanupRefreshTokens` wrapper), `internal/retention/runner.go` (after the `refresh_tokens` cleanup at line 79), `internal/retention/runner_test.go`, `internal/store/retention_test.go`

Two cleanups, batched like `CleanupRefreshTokens`:

```sql
-- name: CleanupDBSCChallenges :execrows
WITH doomed AS (
    SELECT challenge_hash FROM dbsc_challenges
    WHERE expires_at < @cutoff::timestamptz
    ORDER BY expires_at LIMIT @batch_size::int
)
DELETE FROM dbsc_challenges c USING doomed WHERE c.challenge_hash = doomed.challenge_hash;

-- name: CleanupBrowserSessions :execrows
WITH doomed AS (
    SELECT id FROM browser_sessions
    WHERE COALESCE(ended_at, idle_expires_at) < @cutoff::timestamptz
      AND NOT EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.session_id = browser_sessions.id AND rt.expires_at >= @cutoff::timestamptz)
    ORDER BY COALESCE(ended_at, idle_expires_at) LIMIT @batch_size::int
)
DELETE FROM browser_sessions s USING doomed WHERE s.id = doomed.id;
```

Cutoff: challenges at `start`; sessions at `start - 24h`, so a session ended moments ago still answers its browser's next refresh with termination for a day (a deleted session would be answered as unknown, which also terminates; the day keeps the end reason available for investigation). Run the session cleanup after the refresh-token cleanup.

Tests: seed expired and live rows of both tables; after a run only the expired ones are gone; a session with an unexpired refresh token stays.

**Commands:** `go test ./internal/retention ./internal/store -run 'Cleanup|TestRunner' -count=1`.

---

## Task 12: HTTPS for local development and the DBSC test runbook

Shipped in commit 10 as specified. Every claim in the runbook was checked against the code before the commit. A later review changed some of it:
- The variables are named `DEV_HTTPS_CERT` and `DEV_HTTPS_KEY`, because a `VITE_` prefix would expose them to client code as `import.meta.env`.
- Vite reads the files only for the dev server.
- The certificate is `CA:FALSE` with `serverAuth`.
- The script reports a missing or failing `openssl`.

**Files:**
- Create: `scripts/dev-tls-cert.sh`, `docs/development/dbsc-local-testing.md`
- Modify: `web/vite.config.ts`, `.gitignore` (ignore `.dev-tls/`), CLAUDE.md "Dev Startup" (one line pointing at the runbook)

Chrome processes DBSC only over TLS with a certificate it accepts (results Q1), so the `http://localhost:5173` Vite setup never exercises it.

- `scripts/dev-tls-cert.sh` (bash, `set -euo pipefail`, idempotent like `docker/postgres-tls/generate-cert.sh`): with `openssl`, write a self-signed certificate for `localhost` and `127.0.0.1` (SAN, 30 days) and its key to `.dev-tls/`, and print the base64 SHA-256 of its SubjectPublicKeyInfo:
  `openssl x509 -in .dev-tls/cert.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.
- `web/vite.config.ts` (the variables shipped as `DEV_HTTPS_CERT` and `DEV_HTTPS_KEY`; see the note above): when `VITE_DEV_HTTPS_CERT` and `VITE_DEV_HTTPS_KEY` are set, `server.https = { cert, key }` read from those paths; otherwise unchanged. The proxy to `http://localhost:8080` stays.
- Runbook: run the script; start the backend with `COOKIE_SECURE=true` and `EXTERNAL_URL=https://localhost:5173`; start Vite with the two variables; start Chrome with a scratch profile (never the user's own profile): `chrome.exe --user-data-dir=<scratch dir> --ignore-certificate-errors-spki-list=<pin> https://localhost:5173` (Chrome honours the SPKI flag only with `--user-data-dir`); sign in; inspect the session through the DevTools protocol, the method the prototype verified: send the command `Network.enableDeviceBoundSessions`, then record the events `Network.deviceBoundSessionsAdded` (each site's sessions with scope rules, cookie cravings and expiry) and `Network.deviceBoundSessionEventOccurred` (every registration, challenge, refresh and termination with its result) (`dev/plans/2026-12-13-dbsc-prototype-results.md`, Q14); the DevTools Application panel is built on the same protocol but was not inspected, so mention it as an alternative to confirm. Show what each step of the exchange looks like on the wire **as this implementation sends it**: the registration header from `registrationHeader` (no `authorization` parameter, path `/api/v1/auth/dbsc/register`), the instructions from `sessionInstructions`, the challenge header, the refresh request and responses, and the termination JSON. Results Q2 is the reference for the general syntax; its examples use the prototype's paths and its `authorization` parameter, which this implementation does not send. End with the Go test helpers (`dbscBrowser`) for protocol work without a browser.

Test: `bash scripts/dev-tls-cert.sh` twice (second run reuses the certificate and prints the same pin); `cd web && npm run type-check && npm run lint`.

---

## Task 13: Documentation

Shipped in commit 11. It also adds three AUTH entries (AUTH-33 to AUTH-35) for lessons from the implementation review, a `dev/testing-pitfalls.md` §11 item, and §21.2 retention rows.

**Files:** `PLAN.md` (§7.1 session strategy, Appendix A schema, Appendix B endpoints), `dev/deferred-features.md` §14, `dev/implementation-pitfalls.md`, `dev/plans/2026-12-13-session-device-binding-design.md` (one line under "Recommendation" pointing at this plan and its status)

- PLAN.md §7.1: a subsection "Device-bound sessions (DBSC)" stating the session model (one `browser_sessions` row per full sign-in, `sid` in the access token), registration on `/auth/me`, confirmation at the first DBSC refresh and what it retires, the closed-session refresh rule (401, security event, no revocation), the sign-in and logout rules, the newer-session rule, the bound access-token lifetime and why it has a lower bound, the `DBSC_ENABLED` and `COOKIE_SECURE` condition, and the limits (Chrome and Edge only, protection only after confirmation and against a copy on another device). Link the design spike and results for rationale instead of repeating it. Replace the sentence at line 716 that says session lists "are not built; the `refresh_tokens` table described below makes them possible" with one that names `browser_sessions` as the place they would be built. Then reconcile the rest of §7.1 with the implementation, at least: the logout description (around line 670: logout now ends the session row and retires its refresh tokens before responding); the refresh transaction description (around line 744: signing now happens after the transaction, which decides everything under the session lock); and the post-logout and closed-session behaviour (around line 749: a logged-out or DBSC-confirmed session's refresh token now gets 401 with a security event and no revocation). Finish by reading all of §7.1 against the merged code and fixing any other statement it contradicts.
- Appendix A: the two tables and the `refresh_tokens.session_id` column. Appendix B: the two DBSC endpoints (browser protocol, not in the OpenAPI document).
- `dev/deferred-features.md` §14: mark device binding as implemented by this plan (link it), keeping DPoP as rejected with its reason.
- `dev/implementation-pitfalls.md`: new AUTH entries, each with the failure and the rule:
  1. A DBSC refresh refusal must never be an empty 200 (Chrome counts it as success).
  2. DBSC challenges are single-use; Chrome resends its cached proof.
  3. Status codes decide the browser session's fate. Observed in Chrome 158: 500 and 429 are temporary, 400 ends the session, an empty 200 counts as success. From Chromium source (`registration_fetcher.cc`, `main`): the final response after redirects counts; 403 asks for a proof; 407, 429, 5xx and network errors are temporary; other 3xx and 4xx end it.
  4. `Clear-Site-Data` does not end a DBSC session; only termination instructions or a fatal refresh response do.
  5. Registration finds its session from the challenge, never the cookie.
  6. DBSC needs TLS even on localhost.

---

## Task 14: Chrome and Edge verification run

Shipped in commit 12, with the group D review fixes. Results are in the section "Implementation verification, 2026-12-14" of `dev/plans/2026-12-13-dbsc-prototype-results.md`. Every item was observed in Chrome 158, except as listed there. Item 5 ran with a local OIDC provider on `127.0.0.1`, because real GitHub and Google credentials were not used, so the GitHub and Google callbacks and a real provider's own pages were not observed. Edge 159 ran registration and a held refresh only. The run found no server bug. The group D review found one, a cross-account MFA enrollment through the password reset's pending-MFA branch, fixed in the same commit.

**Files:** append a section "Implementation verification, <date>" to `dev/plans/2026-12-13-dbsc-prototype-results.md`; keep run logs out of git.

Follow `docs/development/dbsc-local-testing.md` with the full CVErt Ops stack. Run Chrome and Edge headless where possible (Sam asked for no foreground windows during the prototype), with scratch `--user-data-dir` profiles only, and delete them afterwards. Never use Sam's own Chrome profile or Claude in Chrome. Record each item's result with timestamps:

The Go tests of Tasks 2 to 10 are the acceptance criteria for server behaviour. This run records what Chrome and Edge actually do against the implementation; an item whose case cannot be produced is recorded as not observed, with the reason, and does not fail the plan.

1. Password sign-in → registration (ES256) → confirmation at the first refresh → refresh cookie cleared. Then keep the page active with an in-scope request at least once a minute for 25 minutes, recording each request and each renewal's time: renewals should follow requests made in the last 120 seconds of each cookie's life (results Q5). An idle page not renewing is expected, not a failure.
2. RS256: offer `(RS256)` only by temporarily editing `registrationHeader` in a scratch build (never committed); one registration and two refreshes.
3. Sign-in as another user in the same profile while the first session's cookie is near expiry: no overwrite of the new cookie; the old session terminated.
4. The newer-session rule: produce an old-session refresh carrying the new cookie (as in results Q9, profile 5) and confirm termination.
5. Provider sign-in with an earlier session in the browser, with whichever of GitHub and Google is configured locally (if neither, record the item as not observed). Go tests (`TestProviderStart_EndsSessionNamedByAccessCookie`, Task 7) are the acceptance criteria; this records Chrome's side.
   - Start: with session A live and registered and its bound cookie expired, navigate to `/api/v1/auth/oauth/<provider>` from the address bar (browser-initiated; the SPA's router keeps a signed-in user away from `/login`, `web/src/router/index.ts:187`, so the SPA's buttons are not reachable in this state). Record whether Chrome refreshed A before the start request, whether the start request carried A's cookie, and whether the server ended A with reason `sign_in`.
   - Callback: record the callback request's initiator (CDP `Network.requestWillBeSent`, field `initiator`), its `Sec-Fetch-Site`, and whether it carried an access cookie, and say which kind of navigation produced it: an uninterrupted redirect chain (the provider redirected at once, for example an already-authorized GitHub app) or a navigation from the provider's own page (the user clicked through a consent or sign-in page). These are the two cases results Q9 leaves open. Record each kind observed; mark a kind that did not occur as not observed. The design does not depend on the answer, because the start request already ended A.
   - OIDC: only if a local OIDC provider and connection exist; start from the address bar (`/api/v1/auth/oidc/<connection_id>/login`) and record the same. Otherwise record it as not observed.
6. Logout with an expired bound cookie: Chrome refreshes first, logout ends the session, the next refresh is terminated.
7. Renewal before confirmation. The acceptance criteria are the Go tests (`TestDBSCRefresh_GraceWindowBeforeConfirmation`, Task 9, and the refresh tests of Task 5). In the browser, with a registered, unconfirmed session, delete the access cookie with CDP `Network.deleteCookies`, make an API call, and record which mechanism renewed it: a DBSC refresh held by Chrome (which would also confirm the session), or the SPA's `/auth/refresh` after a 401. Either is correct; record which ran. Do not try to produce two concurrent refreshes from two tabs: the SPA serializes them with the Web Locks API (`web/src/lib/api/client.ts:76–105`).
8. Server restart mid-session and a refresh endpoint forced to 503 (temporary): the session survives.

Report every item recorded as not observed to Sam with the PR.

**Group D ends here (Tasks 11–14):** batch review (3 rounds minimum), then V12 (the full Go and frontend suites, with `pipefail`; read both logs), then commit 12 with its implementation-log entry. Then up to three codex review rounds of the whole branch (defensive phrasing: "critical correctness review of the DBSC session binding"), and the PR to `dev`.

---

## Risks to watch during execution

- **The draft moves.** The W3C draft and Chrome can change field names, status handling or defaults (for example turning on the `aud` claim). Task 6 accepts a correct `aud`; anything else, check the results doc's source references against Chromium `main` before changing behaviour.
- **A refresh-endpoint fault signs everyone out** as their 10-minute cookies expire. The metrics counter (Task 10) and the 503-on-deadline rule are the protections; never answer a database error with a 4xx.
- **The refresh restructure** (Task 2, Task 5) touches the most-tested code in the auth package. Its existing tests are the regression net: do not weaken an assertion to make a test pass.
- **A transient refresh failure at sign-in or logout (found in the group B review, not fixed).** If Chrome's refresh of a confirmed session fails temporarily (5xx, 429, timeout) while it holds a sign-in or logout request, Chrome sends that request without the access cookie, because the cookie has expired and a browser does not send an expired cookie. The request therefore names no session: sign-in ends nothing (the newer-session rule of Task 9 still stops the old session's later refresh from overwriting the new cookie), and logout ends nothing, so the old session renews at its next refresh and the user is still signed in. Fixing it needs a longer-lived cookie that names the session, which this plan does not add. Report it to Sam with the PR.
- **Late cookies.** `RequireAuthenticated` does not read session rows, so a late response can set an ended session's access cookie, which works until it expires (at most 10 minutes). The design spike accepts this; do not add a session lookup to every request in this plan.

## Plan review record

Reviewed on 2026-12-13 before execution: one review by the author (7 findings) and three rounds by codex `gpt-6.3-astra` in one codex session, `01a27235-b825-7c91-ba63-1025b2373042` (25, then 24, then 9 findings). Every finding was applied. The last round's fixes were not re-reviewed (Sam's limit is three codex rounds per plan). No round disputed the design. The findings were about readiness for execution: commit boundaries, test fixtures, generated artifacts, clock consistency, and tests that could pass without exercising their subject. Each round's findings clustered in text the previous round's fixes had added.

The code reviews of the implementation should look hardest at what those last fixes added:

- the execution table and the V1–V12 command blocks (does each commit's verification run what that commit changed?);
- the fixture rules and transitional signatures in Task 1, and the test mappings in Tasks 2 and 5 (does each moved test still test its original subject?);
- the `WaitForLockWaiters` helper (Task 2) and every test that controls an interleaving with it;
- the Task 3 locking contract and interval boundaries;
- the Task 5 replacement fixture for `TestRefreshGrace_RefusesDisabledAccount`.
