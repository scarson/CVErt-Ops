# API 5xx Problems Without Error Text, and Null Bytes Refused Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** No 5xx problem response carries internal error text, the dropped text is logged once with the request's ID, and a null byte in any API path or query parameter is refused with 400 before it reaches a handler or PostgreSQL.

**Architecture:** huma writes every problem response this API uses through `writeResponse` (huma v2.41.0 `huma.go:771`), which first runs the API's response transformers with the request's `huma.Context`. A new transformer in `newHumaConfig` (`internal/api/openapi_spec.go`) takes any `*huma.ErrorModel` with a status of 500 or more whose `errors[]` is not empty, logs the non-nil entries' text once with `ctx.Context()` (which carries the request ID), and returns a copy without `errors[]`. It runs for a handler's plain error, a `StatusError` the handler built itself, and huma's own 5xx problems alike: every problem huma writes. `problemWithoutValues` (the existing `huma.NewError` wrapper) is unchanged. A new chi middleware on the API router, next to `rejectMalformedQuery`, refuses a null byte in the decoded path or in any decoded query key or value. The agent guide's untyped-400 row (`docs/agents.md:309`) gains the new cause.

**Tech Stack:** Go 1.27, huma v2.41.0 (`github.com/danielgtaylor/huma/v2`), chi v5, slog with `internal/log` context attributes, testcontainers Postgres through `internal/testutil`.

**Approval and source:** Sam approved the three behaviours in chat between 20:54 and 20:57 UTC on 2026-12-14: strip `errors[]` from every 5xx response, log the dropped text with the request ID in the same change, and refuse a null byte in any path or query parameter with 400. The defect record is `dev/test-suite-audits/2026-12-14/DECISIONS.md`, section "Security defect: a 500 response carries the internal error text, and a null byte in a CVE ID causes one".

## Living Document Contract

This plan is a living document. Every executing agent MUST update it as
execution progresses, not only at completion.

Where this project has no git repository, every reference below to a SHA,
a branch, or a PR means the nearest durable equivalent the project does
offer (a dated revision, a build identifier, a release tag), and where
none exists the banner states that plainly. An invented SHA is worse than
an absent one: it reads as an anchor and sends the next agent looking for
a commit that never existed.

- **Before any phase claim:** no phase may be claimed while the
  **Plan review** line in Execution Status reads ⬜ NOT RUN. An unreviewed
  plan is not executable. Run the review (`plan-review-cycle`) and let its
  completion flip the line, or — if this plan was legitimately exempted by
  the user — record that at the line as ⏭ SKIPPED with the date, so the
  exemption is visible instead of indistinguishable from an omission. A
  line still reading ⬜ at execution time means the gate was skipped
  silently, which is the one state this record exists to make impossible.
- **On phase claim:** before flipping your own banner, the executor MUST
  check the preceding phase's banner against git reality — a ✅ SHIPPED
  banner's recorded SHA reachable on the default branch, a 🚧 banner live
  per the stale-claim signals below. If a banner does not match reality,
  correct it first. A plan's accuracy is checked by the next agent to
  arrive, not by the one who left it; this is the only read-back the
  contract has. Then flip your own banner to 🚧 IN PROGRESS
  with a claim timestamp (ISO 8601 UTC) and the active branch name. The
  banner MUST NOT include an expected-completion estimate — agents cannot
  reliably estimate their own wall-clock, and a fabricated duration
  becomes a stale anchor that misleads future readers. Followers
  encountering a 🚧 banner determine liveness by observable signals (PR
  existence, recent branch commits), not by arithmetic on expected times.
  See `/writing-plans-enhanced` §Plan construction requirements for the
  stale-claim reclaim protocol.
- **On phase ship:** the executor MUST update that phase's **Execution
  Status** banner with the shipped commit SHA(s) and date. If a PR is
  open, the PR number and URL MUST appear in the Execution Status table.
  Recorded SHAs stay resolvable because this project merges with
  `--merge` and preserves per-commit history; under a squash-merge
  workflow, record the squashed commit that landed on the default branch
  instead, or the banner points at a SHA no reader can find.
  **The banner ships in its own commit, after the work.** A commit
  cannot contain its own hash, so the banner naming a SHA cannot ride
  in the commit that SHA identifies. Commit the work with a pathspec
  that excludes this plan, read the SHA back from git, then commit the
  banner and table update on top. Amending is not a way out — it
  rewrites the SHA you just recorded. Where the phase ships through a
  PR, **On PR merge** below is a second such update for the same
  reason, and lands after the merge.
- **On phase defer:** the executor MUST update the banner with ⏸ status
  AND a prose description of the unblock condition + a link to the
  likely-unblocker artifact (plan page, task, or PR whose own Execution
  Status banner will signal completion). Prose + link is durable across
  paraphrases and scope edits; exact-string coordination between agents
  is not.
- **On PR merge:** the executor MUST record the merge SHA in the banner
  + the Execution Status table.
- **On deviation from the written plan** (scope edits, structural
  refactors, dropped tasks, reordered phases): the executor MUST
  inline-document the deviation in the affected task AND summarize it
  in the Execution Status section's "Deviations" subsection.
  Deviation state MUST NOT live only in PR notes or status reports.
- **On discovery** (pre-existing drift surfaced during execution, new
  bugs found, architectural issues noted): the executor MUST record it
  in the Execution Status section's "Discoveries" subsection with
  pointers to the files/lines affected. Follow-up dispatches read this
  subsection to avoid duplicate discovery work.

**Layout invariant.** Only the two one-line headers — **Plan review** and
**Overall** — sit above the status table; the table follows them directly.
Deviations and Discoveries are subsections
*below* it and MUST NOT be placed above it — the table is what a reader
needs in the first screen, and it stops being that the moment a growing
narrative sits on top of it. Entries in both subsections are a one-line
summary plus a pointer to where the detail lives (the affected task, the
file:line); they are not the place to tell the story.

The plan SHOULD reflect reality at the end of every session that touches
it. Anything worth putting in a status report to the user is worth
putting in the plan.

Rationale: `/writing-plans-enhanced` §Plan construction requirements.
Writing at ship time is
cheap; reconstruction by downstream readers is expensive, compounds
across dispatches, and fails silently when state is split across PR
notes and commit messages.

## Execution Status
<!-- Plan review and Overall are the only lines above the table. New content goes
     in the Deviations / Discoveries subsections below it — never above the table. -->

**Plan review:** ✅ COMPLETED 2026-12-14 — 3 rounds by Astra (Codex gpt-6.3-astra, turns 26-28); round 1 replaced the constructor wrappers with a response transformer, round 2 added the nil-entry case, round 3 found only wording, applied
**Overall:** 3/3 phases shipped; PR #482 merged to dev as `27ad21d3`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — 5xx problems without error text, logged once | ✅ Shipped | `64d751db` | red `api5xx-red`, green `api5xx-green`, break `api5xx-break` |
| 2 — null bytes refused in path and query | ✅ Shipped | `681629a6` | red `apinul-red`, green `apinul-green`, break `apinul-break-query`, guide `apinul-guide` |
| 3 — verification and PR | ✅ Shipped | `94f62385` | PR #482 (https://github.com/scarson/CVErt-Ops/pull/482) merged 2026-12-14 21:32:58 UTC as `27ad21d3`; whole package `api-whole-fix` |

### Deviations
- Task 1.1 and Task 2.1: after Astra's PR review (turn 29), commit `d077f192` added `TestServerErrorProblem_ServiceUnavailableLogsEveryEntry` (a 503, two entries around a nil one) and a repeated-query-value row in `TestRejectNullBytes`. Each was shown red under the wrong implementation it targets. Detail in the implementation log.

### Discoveries
- SCIM routes are under the API router, so a SCIM client that sends a null byte gets the RFC 9457 problem, not a SCIM error body, as it already does from `rejectMalformedQuery` (`server.go:308`). Flagged only.

## What was established before design (read on dev at `73f5d3c7`, rechecked on `c506a1a1`)

1. **A handler's plain error is logged nowhere today.**
   - huma turns a returned non-`StatusError` into a 500 with `NewErrorWithContext(ctx, 500, "unexpected error occurred", err)` (huma v2.41.0 `huma.go:1347`) and writes it. huma logs nothing.
   - No `internal/api` middleware logs 5xx responses (`server.go:259-314`: security headers, CORS, RequestID, client IP, context logger, body limit, Recoverer, metrics, MCP guard, CSRF, no-cache, the two query checks).
   - The huma handlers live in seven files: `auth.go`, `auth_email_verification.go`, `auth_mfa.go`, `auth_password_reset.go`, `auth_sign_in_state.go`, `cves.go` and `cves_fix_status.go`. A search for handler-shaped functions found them. Together they have 55 `return nil, err`, `fmt.Errorf` or `errors.New` returns, and no `slog` call within the four lines before any of them logs the same error. The match at `auth_mfa.go:109` precedes `huma.Error500InternalServerError("internal error")`, not a plain error.
   - Across `internal/api`, a search for a log followed within two lines by an error return found three helpers. `clearEnrollmentPending` (`auth_mfa.go:1522,1531`) returns to callers that return `huma.Error500InternalServerError("internal error")` with no error attached (`auth_mfa.go:897-901,1070-1074`). `checkAdminMFAPermission` (`admin_mfa.go:411-413`) is a chi helper. So in none of them would the new log repeat an existing one.
   - These are text searches. They show no case of logging twice, but they cannot prove there is none.
2. **huma writes every problem response this API uses through `writeResponse`** (`huma.go:763-790`), which calls `api.Transform(ctx, statusStr, body)` before marshalling. That includes the handler-error 500 and a returned `StatusError` (both through `writeResponseWithPanic`, `huma.go:1341-1348`), and `WriteErr` (`error.go:270-283`: validation problems at `huma.go:1330`, the 500 for an unreadable body at `huma.go:2318` written at `huma.go:2143`). `ctx.Context()` is the request's `context.Context`, which carries `request_id` from `contextLoggerMiddleware` (`log_middleware.go:15`) for `logpkg.NewHandler` to write. Transformers run in `Config.Transformers` order. `DefaultConfig` appends the schema-link transformer in a create hook (`defaults.go:83-93`), so a transformer set in `newHumaConfig` runs before it, while the body is still a `*huma.ErrorModel`.
3. **A 5xx built without any non-nil error has no error text in `errors[]`.** Every `huma.Error5xx` call in `internal/api` passes a fixed message and no error, so none of them sends error text today. Their `detail` strings are fixed, and some of them guide clients (for example `auth_password_reset.go:319-320`). This change keeps every `detail`. It removes only `errors[]`, and logs only when there was an entry to remove. A fixed 503 without a preceding log (such as `cves.go:440-441`, "database unavailable") has nothing to drop, so it logs nothing.
4. **Chi handlers write 5xx problems only with fixed text.** `writeProblem` and `writeProblemTyped` (`contract.go:59,86`) write no `errors[]`. `writeProblemWithErrors` (`contract.go:71`) writes `errors[]`, but every call passes 400 or 422. Every chi 5xx detail is a string literal, for example `admin_deliveries.go:60`, `alert_rules.go:1094,1197`, `check.go:255,315` and `mcp.go:244`. The chi writers are not changed.
5. **No route legitimately returns an `errors[]` entry in a 5xx,** from items 3 and 4. So stripping `errors[]` from every 5xx removes nothing a client is meant to read.
6. **The decoded path is `r.URL.Path`.** net/http decodes `%00` into a NUL byte there (and keeps `RawPath` empty unless the path has an escape that the default encoding would not produce). A raw NUL byte cannot reach a handler, because the server refuses control characters in the request target. Query keys and values are decoded by `url.ParseQuery` (`r.URL.Query()`). `rejectMalformedQuery` (`middleware_malformed_query.go:14`) already refuses a query string that does not parse, ahead of where the new middleware goes.

## Decisions taken in this plan

- **Where the 5xx rule lives: one huma response transformer,** `serverProblemWithoutErrorText`, set as the first entry of `cfg.Transformers` in `newHumaConfig`. Wrapping the two error constructors instead was rejected in plan review. A handler that builds `huma.Error500InternalServerError(msg, err)` goes through `huma.NewError`, which has no request context. huma then writes that `StatusError` directly, without calling either constructor again. So constructor-time logging cannot carry the request ID on every path, and cannot guarantee one record per response. The transformer sees each problem response huma writes once, with its context. That covers every problem huma itself writes, all of which are `*huma.ErrorModel` (this API sets no custom error type).
- **Not covered:** a body that huma writes without transforming, such as a `[]byte` or a streaming function (`huma.go:1390-1398`), and a custom `StatusError` type that is not `*huma.ErrorModel`. `internal/api` uses neither for an error response.
- **What the transformer does:**
  - It acts only on a `*huma.ErrorModel` whose `Status` is 500 or more and whose `Errors` slice is not empty. Every other value is returned unchanged.
  - **Removal and logging are separate.** For every such model, it returns a shallow copy with `Errors` nil. huma's constructor leaves a nil slot for each nil error (`error.go:243-259`), so `huma.Error500InternalServerError("internal error", nil)` would otherwise send `"errors":[null]`.
  - It writes one record, and only when at least one entry is non-nil: `slog.ErrorContext(ctx.Context(), "server error problem; the error text is left out of the response", "status", model.Status, "detail", model.Detail, "error", <the non-nil entries' texts joined by "; ">)`.
  - Because it returns a copy, a `StatusError` value that a handler keeps and returns again is not changed. Every other member (`type`, `title`, `status`, `detail`, `instance`) is kept.
- **An entry's logged text** is its `Message`, followed by ` (<Location>)` when it has a location. Its `Value` is never logged, because it can hold request data (the reason for `problemWithoutValues`). For a handler's plain error, huma's default constructor makes `Message` the error's `Error()` text (`error.go:243-260`).
- **`problemWithoutValues` and the chi writers are unchanged.** 4xx problems therefore keep their `errors[]` messages and locations.
- **The null-byte check covers the API router only** (`apiRouter`, mounted at `/api/v1`, `server.go:612`).
  - Every path and query parameter that reaches a handler or the store is under it. The root router's own routes (`/healthz`, `/readyz`, `/metrics`, the SPA and docs) take no parameters to the store.
  - It goes in as `apiRouter.Use(rejectNullBytes)`, directly after `apiRouter.Use(rejectMalformedQuery)` (`server.go:308`). A query that does not parse keeps its existing 400.
  - The earlier refusals keep precedence: `srv.mcpGuard` and `csrfProtect` (`server.go:303-306`) can answer 403 to a request that also holds a null byte. Either way the request is refused before any handler. Sam's rule is about what reaches the API, and the null-byte 400 is the answer for every request that passes those two checks.
- **The null-byte problem** is an untyped RFC 9457 problem, the same kind `rejectMalformedQuery` writes: `writeProblem(w, http.StatusBadRequest, "the request path or query holds a null byte")`.
- **The agent guide:** the untyped-400 row (`docs/agents.md:309`, "A malformed query string (a semicolon separator, a bad percent escape), a credential in the URL, …") gains "a null byte in the path or the query" after the malformed query string. The orchestrator assigned this edit after PR #462 merged (`071e7d55`). `internal/api/agent_guide_test.go` checks the problem types and the limits table, not this row. `openapi.json` is not changed: the middleware is not a huma operation, and the transformer does not change any schema.
- **Out of scope:** a null byte inside a JSON body. If one is seen to reach the database during this work, it is reported to the orchestrator and not fixed here.

## Files

- Modify: `internal/api/openapi_spec.go` (the transformer function next to `problemWithoutValues`, and one `cfg.Transformers` line in `newHumaConfig`).
- Create: `internal/api/middleware_null_byte.go`.
- Modify: `internal/api/server.go` (one `apiRouter.Use` line after `server.go:308`).
- Modify: `docs/agents.md` (the untyped-400 row, line 309).
- Create (tests): `internal/api/server_error_problem_test.go`, `internal/api/middleware_null_byte_test.go`.
- Create: `dev/implementation-log/2026-12-14T<HHMM>Z-api-5xx-problems-and-null-bytes.md`.
- Do NOT edit: `internal/api/smoke_test.go` (including `TestNullByte_CVEEndpoint`), `server_test.go`, `scim_groups_handler_test.go`, `mcp_http_test.go` (the api session's units).

## Pitfalls that apply

- `dev/testing-pitfalls.md` line 193 (a test that replaces the default slog logger must not run in parallel): the log-asserting tests use `testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)`, are serial, and select their own records by `request_id` (sent as the `X-Request-Id` request header, which chi's `RequestID` middleware adopts) or by a unique error text, through `CapturedLog.JSONRecords`. Never assert on the whole buffer.
- `dev/implementation-pitfalls.md` (null bytes, the feed-adapter entry near line 669): PostgreSQL text rejects `\x00` with SQLSTATE 22021. The same root cause applies here at the API edge.
- Test seeding (CLAUDE.md "Test data seeding"): the positive control seeds CVE-2021-44228 with `db.SeedTestCVE`, the helper existing CVE tests use (`cves_test.go:726`), not raw SQL.

## Phase 1 — 5xx problems without error text, logged once

**Execution Status:** ✅ SHIPPED at `64d751db` on 2026-12-14 (PR #482 merged at `27ad21d3`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md (the project's testing pitfalls; line 193 is the log-capture rule)
Follow TDD: write failing test → implement → verify green. Cover the error paths and edge cases as you write the tests.

### Task 1.1: Tests (red first)

Create `internal/api/server_error_problem_test.go` (ABOUTME header, package `api`). Every test in it is serial, because it captures the default logger with `logs := testutil.CaptureDefaultLog(t, testutil.JSONLog, nil)`, and DB-free. Each one:
- builds the server with `newDBFreeTestServer(t)` (`openapi_test.go:30`) and takes `h := srv.Handler()`;
- registers its test-only operation on `srv.humaAPI` with `huma.Register`, after `srv.Handler()` returns and before the first request (operation paths are relative to `/api/v1`);
- serves its requests with `httptest.NewRecorder` and `h.ServeHTTP`;
- sends `X-Request-Id: <id>`, where `<id>` is unique to the test (built from `t.Name()`). chi's `RequestID` adopts that header (chi `middleware/request_id.go:70`).

Tests 1 to 3 check the response and the log the same way (test 4 checks the response and that there is no record):
- **Response:** status 500 and `Content-Type` `application/problem+json`. The body, decoded into `map[string]any`, has its `detail` and no `errors` member. The raw body contains none of the error's text.
- **Log:** `logs.JSONRecords(t, "request_id", id)` has exactly one record at level `ERROR`, with `status` 500 and the expected `error` text. `logs.JSONRecords(t, "error", <expected text>)` also has exactly one record, so a second record without the request ID cannot go unnoticed.

The tests:
1. `TestServerErrorProblem_PlainHandlerErrorIsLoggedNotSent`: the operation `GET /test-only/plain-error` returns `nil, fmt.Errorf("probe store call %s: %w", id, errors.New("relation probe_table does not exist"))`. The `detail` is "unexpected error occurred". The expected `error` is the wrapped error's full text. The raw body must not contain `probe store call` or `probe_table`.
2. `TestServerErrorProblem_HandlerBuiltServerErrorIsLoggedNotSent`: the operation `GET /test-only/built-error` returns `nil, huma.Error500InternalServerError("internal error", errors.New("probe built " + id))`. The `detail` is "internal error". The expected `error` is `probe built <id>`.
3. `TestServerErrorProblem_ReturnedErrorModelLogsMessageAndLocationOnly`: the operation `GET /test-only/model-error` returns `nil, &huma.ErrorModel{Status: 500, Title: "Internal Server Error", Detail: "internal error", Errors: []*huma.ErrorDetail{{Message: "probe model " + id, Location: "probe.location", Value: "probe-secret-value"}}}`. The expected `error` is `probe model <id> (probe.location)`. Neither the raw body nor the raw log buffer may contain `probe-secret-value`.
4. `TestServerErrorProblem_NilErrorEntryIsDropped`: the operation `GET /test-only/nil-error` returns `nil, huma.Error500InternalServerError("internal error", nil)`. Expected: status 500, `detail` "internal error", no `errors` member (on the unchanged tree the body holds `"errors":[null]`), and no `ERROR` record for the request ID, since there is no text to log.
5. `TestServerErrorProblem_ValidationProblemKeepsItsErrors`: the real login route, `POST /api/v1/auth/login`, with body `{"email":"not-an-email","password":"short"}`, `Content-Type: application/json` and the `X-Request-Id` header. Expected:
   - status 422;
   - `errors` holds an entry with location `body.email` and one with location `body.password`, each with a non-empty message and no `value` member;
   - `logs.JSONRecords(t, "request_id", id)` holds no `ERROR` record.

   This test is a regression guard. It passes before and after the change, and is reported as a pass, not as a red.

Run the five tests on the unchanged tree with `test-targeted` (label `api5xx-red`) and keep the log. Tests 1 to 3 must fail, both because the body holds the text and because no record exists. Test 4 must fail on the `errors` member. Test 5 must pass.

### Task 1.2: Implementation

In `internal/api/openapi_spec.go`:
- Add `serverProblemWithoutErrorText(ctx huma.Context, _ string, v any) (any, error)`, which implements the behaviour under "Decisions". Its comment says why:
  - a 5xx problem's `errors[]` holds the handler's error text, which can name tables, columns and constraints;
  - the transformer is where every huma problem response this API uses passes with its request context, so each text is logged once, with the request ID, and left out of the response.
- In `newHumaConfig`, after `cfg := huma.DefaultConfig(...)`, set `cfg.Transformers = append([]huma.Transformer{serverProblemWithoutErrorText}, cfg.Transformers...)` with a comment that it must run before the schema-link transformer that `DefaultConfig`'s create hook appends.
- Do NOT change `init`, `problemWithoutValues`, `writeProblem`, `writeProblemTyped` or `writeProblemWithErrors`.

Run the five tests: green (label `api5xx-green`).

BEFORE marking this task complete:
1. Review tests against dev/testing-pitfalls.md
2. Run tests and confirm green
If any test assertion races, flakes, or fails nondeterministically, the fix is deterministic synchronization — NOT assertion removal or weakening. If that cannot make the assertion pass reliably, STOP and raise it to the orchestrator.

### Task 1.3: Break test

Remove the `cfg.Transformers` line from `newHumaConfig`, leaving the function in place. Run tests 1 to 5 (label `api5xx-break`): tests 1 to 4 must go red again, and test 5 stays green. Restore the change and confirm that the tree matches the fix (`git diff --ignore-cr-at-eol --stat`).

## Phase 2 — null bytes refused in path and query

**Execution Status:** ✅ SHIPPED at `681629a6` on 2026-12-14 (PR #482 merged at `27ad21d3`)

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read dev/testing-pitfalls.md
Follow TDD: write failing test → implement → verify green.

### Task 2.1: Tests (red first)

Create `internal/api/middleware_null_byte_test.go` (ABOUTME header, package `api`):

1. `TestRejectNullBytes` (parallel; table with `t.Run` per row): wrap a recording `next` handler (sets a flag, writes 204) in `rejectNullBytes`, and serve `httptest.NewRequest` targets:
   - `/api/v1/cves/CVE-2021-44228%00injected` (path), `/api/v1/cves?q=a%00b` (query value), `/api/v1/cves?a%00b=1` (query key): each answers 400 with `Content-Type` `application/problem+json`, a body whose `status` is 400, `title` "Bad Request" and `detail` "the request path or query holds a null byte", and `next` not called;
   - controls `/api/v1/cves/CVE-2021-44228` and `/api/v1/cves?q=log4j&a=1`: `next` called, 204.
2. `TestNullByteRefusal_CVERoutes` (parallel, DB-backed): `db := testutil.NewTestDB(t)`, `ts, token := newCVETestServer(t, db)` (`cves_test.go:642`), `db.SeedTestCVE(t, "CVE-2021-44228", "CRITICAL", nil)`. Requests with the `access_token` cookie, one subtest each:
   - `GET /api/v1/cves/CVE-2021-44228` answers 200 and its body's `cve_id` is CVE-2021-44228 (positive control);
   - `GET /api/v1/cves/CVE-2021-44228%00injected`, `GET /api/v1/cves?q=log4j%00x` and `GET /api/v1/cves?q%00=log4j` each answer 400 with the problem above (problem+json, status 400, the detail).

Add a pass-through stub `rejectNullBytes(next) = next` in the new file `internal/api/middleware_null_byte.go` (ABOUTME header) and the `apiRouter.Use(rejectNullBytes)` line in `server.go`, so the tests compile and fail on behaviour. Run both tests (label `apinul-red`) and keep the log. The three refusal rows of test 1 must fail (`next` called). In test 2, each of the three refusal subtests must fail, because it gets something other than the 400 problem. Record the status and body each one actually got. Phase 1 is in place by then, so the path request is expected to answer 500 with no `errors[]` (the SQLSTATE 22021 text is only in the log). The `q` value reaches PostgreSQL (`cves.go:457,491-493`, `internal/store/cve.go:161-164`), so it may answer 500 too. The query key is not a defined parameter and may answer 200. The positive-control subtest must pass.

### Task 2.2: Implementation

Replace the stub: `rejectNullBytes` answers `writeProblem(w, http.StatusBadRequest, "the request path or query holds a null byte")` and returns when `strings.IndexByte(r.URL.Path, 0) >= 0`, or when any key or value of `r.URL.Query()` contains a NUL byte; otherwise it calls `next`. Its comment says why: PostgreSQL text refuses `\x00` (SQLSTATE 22021), so a null byte in a parameter would reach the store and answer 500; net/http has already decoded `%00` in `r.URL.Path` and `r.URL.Query()`; it runs after `rejectMalformedQuery`, so a query that does not parse is refused there first. Put the `apiRouter.Use` line directly after `apiRouter.Use(rejectMalformedQuery)`.

Run both tests: green (label `apinul-green`).

### Task 2.3: Break test

Make `rejectNullBytes` check only the path (drop the query check), run both tests (label `apinul-break-query`): the two query rows of test 1 and the two query subtests of test 2 go red. Restore and confirm with `git diff --ignore-cr-at-eol --stat`.

### Task 2.4: The agent guide

In `docs/agents.md`, the untyped-400 row of section 7 (line 309) becomes: "A malformed query string (a semicolon separator, a bad percent escape), a null byte in the path or the query, a credential in the URL, …". The rest of the row is unchanged. Run `TestAgentGuideRoute_ServesEmbeddedGuide` and `TestAgentGuide_AgreesWithCode` (`internal/api/agent_guide_test.go`) and confirm green. The guide has one copy, embedded by `docs/embed.go`.

BEFORE marking this phase complete:
1. Review tests against dev/testing-pitfalls.md
2. Run tests and confirm green

After completing Phases 1 and 2:
Review the batch once, from a perspective the individual tasks did not apply: what a client of the API sees in each changed response, and whether any existing test in `internal/api` asserted a 5xx `errors[]` text or a null-byte response (search `internal/api/*_test.go` for `errors[0]`, `"errors"` and `%00`). Run further rounds only while the previous round produced material findings.

## Phase 3 — verification and PR

**Execution Status:** ✅ SHIPPED at `94f62385` on 2026-12-14 (PR #482 merged at `27ad21d3`; CI green on 94f62385)

1. Commit Phase 1 and Phase 2 as separate commits (`fix(api): …`), each subject saying what the change does.
2. `go vet ./internal/api/` and `golangci-lint run --allow-parallel-runners ./internal/api/...`: no issues.
3. Race: the seven new tests (five in `server_error_problem_test.go`, two in `middleware_null_byte_test.go`), `--race --count 3`, through `test-targeted`.
4. Whole-package run of `./internal/api` through `test-targeted --whole-package` (send the orchestrator one line before it starts). Known environment fault: `TestDryRun_StatementTimeoutAnswersTimeLimit` fails on unchanged dev because the Docker VM clock runs fast (answers after about 9.6 s, wants 10 s). If it is red, name it and do not change it. Any other failure is investigated.
5. `diff-cases` of the whole-package run against a whole-package run of the base, if one exists in the campaign's run logs; otherwise list the added cases (the seven tests and their subtests).
6. Run the project's `security-review` skill on the diff and record its result.
7. Implementation log entry, then the Astra PR review, phrased as a correctness and regression review.
8. PR to `dev`, titled as a fix, with the before and after responses, the red and green logs, the added cases, and the ready line to the orchestrator after green CI on the head commit.
