# Test audit API-U2, API-U6f, API-U6b: smoke and feeds tests, middleware assertions — plan

**Goal:** Three small test-only units of the 2026-12-14 test-suite audit for `internal/api`, each its own PR:

- **API-U2.** Remove the second Postgres container that `TestSmokeHealthz` starts, and take the eight registry non-writers among the `TestAdminFeeds_*` tests out of the serial phase. Every test keeps its name and its assertions.
- **API-U6f.** Make `newAuthTestServer` fail on a `NewServer` error, make `TestRequireAuthenticated_AuthHeaderNoBearerPrefix` test the cookie fallback its name claims, and make `TestRequireSiteAdmin_UnknownUser_500` assert on its own log record. Added by the orchestrator: make `TestRequireAuthenticated_APIKey_Valid` wait for and assert the asynchronous `last_used_at` update, and make the SCIM audit fixture flush its audit writer before the database closes.
- **API-U6b.** Make the smoke tests that cannot fail reach the code their names claim: `TestMiddleware_RequestID_404`, `TestPathTraversal_CVEEndpoint`, `TestNullByte_CVEEndpoint`. Add a real test of the panic recoverer, and rename `TestMiddleware_Recoverer_CVEPanic`, which never panics, to what it tests.

**Architecture:** Changes to test files of `internal/api` only: `smoke_test.go`, `feeds_test.go`, `middleware_auth_test.go`, `middleware_site_admin_test.go`, `scim_audit_test.go`, `server_test.go`. No production code, no `internal/testutil`. The three phases run one after another, each starting after the previous phase's PR has merged, because each updates this plan's Execution Status.

**Tech Stack:** Go 1.27 `testing`, `internal/testutil`, the campaign runner `test-targeted` (`C:/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted`).

**Source:** fix units API-U2, API-U6f and API-U6b in `dev/test-suite-audits/2026-12-14/inventory-internal-api.md` (findings API-4, API-6, API-11, API-13, API-22). Campaign rules: `dev/test-suite-audits/2026-12-14/CAMPAIGN.md` (sections 4, 5, 7, 10).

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

**Plan review:** Phase 1 ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, `gpt-6.3-astra`, cross-model). Phases 2-3: round 3 (Astra turn 8) said "revise before execution"; revised, with two tasks the orchestrator added (2.4, 2.5); round 4 (Astra turn 20) said "revise before execution; no further review round needed for these specific corrections"; applied. PR #409, which held `middleware_auth_test.go`, `middleware_site_admin_test.go` and `server_test.go`, merged at `b4610e38`. Phase 2's PR review (Astra turn 27): fix the API-key wait's deadline (done, `11e4d7a7`), then ready.
**Overall:** All phases shipped: PR #347 merged at `ac04f2da`, and PR #468 at `07292c55`, both on 2026-12-14. PR #409 merged at `b4610e38` (2026-12-14 16:56 UTC). Phase 3 shipped too: PR #478 merged at `59b2e36f`. **3/3 phases shipped.** The null-byte half of Task 3.2 was dropped (Deviations); PR #482's `TestNullByteRefusal_CVERoutes` covers it, and whether to remove `TestNullByte_CVEEndpoint` is with Sam.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — API-U2: `TestSmokeHealthz` on `NewTestDB`, feeds non-writers in parallel | ✅ Shipped | `467898e5`, `512be102` | PR #347 https://github.com/scarson/CVErt-Ops/pull/347 merged at `ac04f2da`; Astra PR review turn 5: ready |
| 2 — API-U6f: middleware assertions | ✅ Shipped | `52eb7ef6`, `11e4d7a7` | PR #468 https://github.com/scarson/CVErt-Ops/pull/468 merged at `07292c55`; CI passed every job on head `197063bd`; Astra turn 28: ready |
| 3 — API-U6b: smoke assertions | ✅ Shipped | `e7d3f3ea`, `9853b239` | PR #478 merged at `59b2e36f`; https://github.com/scarson/CVErt-Ops/pull/478; the null-byte task was dropped (Deviations); +2 cases after the rename map; 3 breaks red |

### Deviations
- Task 1.1: the reference before-run is a rerun on the fast-forwarded branch base `23e5558c`, not the 07:21 UTC run (see the note in Task 1.1).
- Task 1.2 Step 5: `TestSmokeHealthz` was not rerun alone (it passed in the after-run); `TestSmokeHealthzNilDB` ran alone after the PR review (see the step).
- Round 3 (turn 8) for Phases 2-3, all applied:
  - a self-contained selection command;
  - synchronous `ServeHTTP` for the cookie-fallback subtest;
  - `user_id` compared as a string;
  - refreshed line numbers;
  - a decoded problem body, a break for each smoke test, and the positive control stopping the parent;
  - a checked `chi.Router` assertion and a log entry with `Write` and `Panic`;
  - the retired Codex slot directories removed;
  - `diff-cases` `DIFFERENT` exiting 1;
  - Phase 1's merge SHA.
- Added by the orchestrator (2026-12-14): Task 2.4 (the API-key test waits for and asserts `last_used_at`) and Task 2.5 (the SCIM audit fixture flushes its audit writer before the database closes).
- Phase 2, as executed on `c11efe56`:
  - Task 2.0 Step 1: the selection came from the toolsmith tool `go-tests-reaching` (`go/ast`) instead of the inline Python walk, which the toolsmith rule forbids writing by hand. 111 names: 99 reaching `newAuthTestServer`, one more than at `7314228e`; 11 `TestSCIMAudit_*`; 1 control.
  - Line numbers on `c11efe56`: the Bearer check is `middleware_auth.go:55`, the async last-used block `:154-157`, the site-admin message `middleware_site_admin.go:30`, and the audit writer is created at `scim_audit_test.go:66`.
  - Task 2.2's break was restored with `git checkout`, as planned. Task 2.5's temporary code was removed with `git checkout` of `writer.go`, and `scim_audit_test.go` was restored from a saved copy with `cp`.
  - Task 2.6 Step 2: the race run covered 15 selected tests: four middleware tests (three changed, plus `TestRequireAuthenticated_NoCredentials_401`, the builder break's test) and all 11 SCIM audit tests, 10 of which use the changed fixture (`TestSCIMAudit_TokenCreateSecurityEvent` builds its own server through `newSCIMAdminEnv`).
  - Task 2.4, after the PR review (Astra turn 27): one 5 s context now bounds the whole post-request wait, every read and every pause, at `11e4d7a7`. Before, each read had its own 5 s timeout and could run past the deadline. The break and race runs were repeated (`api-u6f-break-lastused-2`, `api-u6f-lastused-race3`).
- Phase 3, as executed on `07292c55`:
  - **Task 3.2's null-byte half was dropped** (orchestrator, option (b)). Its run found the product defect in Discoveries, so `TestNullByte_CVEEndpoint` stays exactly as on `dev`, and its stronger version follows the product fix. Only `TestPathTraversal_CVEEndpoint` moved to the new fixture. Its break is `api-u6b-break-traversal-2`, rerun on the final code.
  - Task 3.2 Step 1: the fixture is a helper type, `cveEndpointFixture`, rather than code in each parent test. It sends the token as a `Cookie` header, because `requestCookie` is not visible from `package api_test` and gosec G124 refuses an `http.Cookie` literal.
  - Task 3.3 Step 3: no executable reference to the old name remains. It still appears in this plan, in the dated implementation log, and in the dated audit inventory (`inventory-internal-api.md:235,246`), which records the finding as it stood.
  - After the PR review (Astra turn 30), `TestMiddleware_RequestID_404` and the CVE-endpoint fixture no longer follow redirects (`noRedirectClient`), at `9853b239`. A regression that redirected either request elsewhere could otherwise have passed on the redirect target's answer.
  - Line numbers on `07292c55`: `r.Use(middleware.Recoverer)` is at `server.go:289` (Astra turn 30). The before-run log records HEAD `6fbc8476`, the plan-only claim commit on top of `07292c55`. The orchestrator approved the temporary edit after PR #463 merged.
- Plan review: independent cross-model rounds by the session's Astra collaborator (`codex-collab` session `cvert-testaudit-api`), not `plan-review-cycle`. The campaign rules forbid starting Claude subagents (`CAMPAIGN.md` section 11, "No further Claude agents"), and the orchestrator assigned the review to Astra. Round 1 (turn 3, API-U2 alone): eight findings, applied. Round 2 (turn 4, all three units): Phase 1 ready after one fix; Phases 2-3 revised (transitive test selection, positive-control identity, exact log assertion, a recoverer test through chi's request log entry, the malformed-input contract fixed before running, sequential phases).

### Discoveries
- **Product defect, Task 3.2 (reported to the orchestrator 2026-12-14 ~20:55 UTC).** The orchestrator chose to ship U6b without the null-byte change: `TestNullByte_CVEEndpoint` stays exactly as on `dev`. It recorded both issues for Sam at the top of `dev/test-suite-audits/2026-12-14/DECISIONS.md`. Sam approved the product fix at about 21:00 UTC, which another session is making: strip `errors[]` from 5xx responses, log the text, and refuse a null byte in a path or query with 400. This session strengthens `TestNullByte_CVEEndpoint` after that PR merges.
  - The request: `GET /api/v1/cves/CVE-2021-44228%00injected`, authenticated, on a database that stores CVE-2021-44228 (run `api-u6b-cve-green`, base `07292c55`).
  - The answer: **500**, body (its `$schema` field omitted here) `{"title":"Internal Server Error","status":500,"detail":"unexpected error occurred","errors":[{"message":"get cve detail: ERROR: invalid byte sequence for encoding \"UTF8\": 0x00 (SQLSTATE 22021)"}]}`.
  - The contract decided before the run: 404, the problem "CVE not found".
  - Two observations:
    - `getCVEHandler` (`internal/api/cves.go:531-541`) passes the ID to PostgreSQL unchecked, and the `\x00` error becomes a 500;
    - the 500 body carries the wrapped database error's text to the client.
  - The traversal request `..%2F..%2Fetc%2Fpasswd` answered the expected 404 problem.

## Context the executor needs

**Runner.** Every run goes through `test-targeted go --cwd <worktree root> --pkg ./internal/api --run <name>... --label <label> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api`. Never `go test` directly and never `--whole-package`. The worktree needs `web/dist` (`cp -r ../../../web/dist web/dist` from the worktree root if missing). In the runner's logs a `pause` event marks a **parallel** test; a top-level test without one ran serially.

**Codex slots.** `codex-collab` reserves a campaign slot itself (since 2026-12-14 08:02 UTC); do not use the old `codex-slots` directories. `start` and `send` wait for a slot; `STATUS: SLOT_TIMEOUT` (exit 6) means rerun.

**Before each phase:** `git fetch origin`, cut the phase's branch from `origin/dev`, and check `gh pr list --base dev --state open --json number,title,files` for the phase's files. None of the four files was claimed on 2026-12-14.

**Per PR (`CAMPAIGN.md` section 10):** targeted runs pass (status lines and log paths in the body); the case set before and after (`test-targeted diff-cases`), with any row loops inside a test stated; a break test where required; before-and-after timing for a performance fix; Astra review; `golangci-lint run --allow-parallel-runners ./internal/api/...` clean; an entry in `dev/implementation-log/` for each commit (`dev/implementation-log/README.md`); only the phase's files plus this plan and the log entries.

**Commits per phase:** (1) the test change and its implementation-log entry, committed with a pathspec that excludes this plan; (2) this plan, with the phase's banner and table naming the SHA of (1), and a separate implementation-log entry for that commit. After the PR merges, the merge SHA goes into the banner and table in the next phase's branch as its own commit with its own log entry, before that phase's work; for the last phase, in a small docs PR. The first commit of Phase 1 also adds this plan file itself (the plan has not been committed before), so Phase 1's commit (1) includes the plan with its banners at ⬜ and the plan's SHA-bearing update follows as commit (2).

## Phase 1 — API-U2: `TestSmokeHealthz` on `NewTestDB`, feeds non-writers in parallel

**Execution Status:** ✅ SHIPPED at `467898e5` (record `512be102`) on 2026-12-14 (PR #347 merged at `ac04f2da`). After-run package elapsed 9.02 s against 15.38 s before, case set the same; Astra PR review turn 5: ready.

Branch `claude/test-audit-api-u2`. Files: `internal/api/smoke_test.go` (only `TestSmokeHealthz`, the ABOUTME lines and imports), `internal/api/feeds_test.go`.

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §1 (concurrency) and §16 (test infrastructure hygiene)

This is a test-only change. Its "failing test first" step is the break test in Task 1.2, which proves the changed test still detects a broken `/healthz`.

### Background

- **Go scheduling.** A top-level test without `t.Parallel()` runs before any top-level parallel test is released, and a parallel test runs only alongside other parallel tests (Go `testing`, `T.Parallel`; `testing/testing.go:1958-1959,2133-2152,2187-2205` in Go 1.27.5). Parallel subtests of a serial parent run while that parent runs, so they cannot overlap another serial top-level test.
- **The feed registry.** `internal/ingest/feeds.go:25-80`: a process-wide `registeredFeeds` slice behind `feedMu`; writers `RegisterFeed` and `ResetRegistry`; readers `AllFeedNames` and `IsKnownFeed` (`QueueForFeed` does not read it). In the `internal/api` test binary the only writers are `TestAdminFeeds_RegisteredGenericFeedVisible` (`feeds_test.go:284-286`) and `TestAdminFeeds_TriggerRegisteredGenericFeed` (`:331-333`). Each registers `acme-scanner` and calls `ResetRegistry` in `t.Cleanup`. Command: `grep -rnE 'RegisterFeed\(|ResetRegistry\(' --include='*.go' internal cmd`; the other hits are `internal/ingest`'s own tests and `cmd/cvert-ops/feeds.go`, neither linked into this binary. Server construction and config reload do not register feeds (`server.go:134`, `admin_reload.go:34`).
- **Why the eight non-writers can run in parallel.** The two writers need exclusive ownership of registration and cleanup: run concurrently, they could register the feed twice or clear each other's registration, and `RegisteredGenericFeedVisible` asserts an exact count (`feeds_test.go:313-328`). Kept serial, they run while no parallel test runs, and their cleanup empties the registry before the next test starts, so every parallel test sees an empty registry that does not change. The eight non-writers: `ListWithSeededData` and `ListEmptyDB` compare the response with `AllFeedNames()` (`feeds_test.go:118-119,179-191`); the four trigger tests reach `IsKnownFeed`; `RequiresAuth` and `NonSiteAdmin_403` are refused by middleware before any handler (`server.go:289-297`). No other test in this binary asserts on this registry (`grep -rn 'admin/feeds\|AllFeedNames\|KnownFeeds' internal/api/*_test.go`; the feed sets in `check_test.go` and `check_integration_test.go` are the version check's, `internal/check/feeds.go:92-101`).
- **`TestSmokeHealthz`** (`smoke_test.go:22-118`) is in the external package `api_test`, which shares the test binary and its `TestMain` (`main_test.go:12`, `testutil.Run`), so `testutil.NewTestDB` works there. Its own container (`smoke_test.go:33-48`) has no owner labels, so the leftover sweep in `internal/testutil/owner.go` cannot remove it if the binary is killed; it took 12.21 s in the campaign baseline and 5.35 s in this unit's reference before-run at the branch base (4.82 s in an earlier run on the previous base, Task 1.1). Its old database was empty and unmigrated; nothing in the test depends on that (`/healthz` reads no database, `server.go:588-595`).
- **The pool ping must stay.** The test now fails if its pool cannot connect (`smoke_test.go:61-63`). `NewTestDB` creates its pools without connecting them (`internal/testutil/postgres.go:135-186`; `pgxpool` connects lazily), and neither `NewServer` nor `/healthz` connects. Dropping the ping would lose that failure condition.

### Task 1.1: Before-measurement (done)

Run on 2026-12-14 at 07:21 UTC, before this plan's review: `test-targeted go ... --run-file C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u2-names.txt --label api-u2-before`. The names file lists `TestSmokeHealthz` and the ten `TestAdminFeeds_*` tests. Result: `STATUS: PASS`, 11 cases, package elapsed 13.26 s, `WALL` 25.32 s, log `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/20261214T072120Z-api-u2-before.jsonl`. Ten feeds tests serial; `TestSmokeHealthz` parallel (4.82 s). The first feeds test (`ListWithSeededData`, 6.40 s) carries the shared container start. Both DB slots were free (`test-targeted slots`).

**Deviation (Task 1.1):** `origin/dev` moved after that run (PRs #331, #333 and #337 merged; the branch was fast-forwarded to `23e5558c`), and the orchestrator asks for every "before" case set to come from a run on the branch base. The reference before-run is therefore the rerun at `23e5558c` on 2026-12-14 at 07:36 UTC, label `api-u2-before-base`: `STATUS: PASS`, 11 cases, package elapsed 15.38 s, `WALL` 26.62 s, log `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/20261214T073628Z-api-u2-before-base.jsonl`; ten feeds tests serial, `TestSmokeHealthz` parallel (5.35 s), `ListWithSeededData` 7.29 s with the container start; both DB slots free. The first run stays as a second data point.

### Task 1.2: `TestSmokeHealthz` on `NewTestDB`

**Files:** Modify `internal/api/smoke_test.go`.

- [x] **Step 1:** In `TestSmokeHealthz`, replace the container block, the pool construction and the pool's cleanup (lines 33-60, including `t.Cleanup(pool.Close)`; `NewTestDB` closes its own pools, `internal/testutil/postgres.go:158-176`) with `db := testutil.NewTestDB(t)`. Keep the ping, now on the test database's pool: `if err := db.Store.Pool().Ping(ctx); err != nil { t.Fatalf("ping db: %v", err) }` (`internal/store/store.go:58`). Pass `db.Store` to `api.NewServer` in place of `store.New(pool)`. Keep `t.Parallel()`, the `/healthz` and `/metrics` requests and every assertion unchanged.
- [x] **Step 2:** Remove the imports this leaves unused (`pgxpool`, `tcpostgres`, `internal/store` if nothing else uses it: `grep -nE 'pgxpool\.|tcpostgres\.|store\.' internal/api/smoke_test.go`) and add `github.com/scarson/cvert-ops/internal/testutil`.
- [x] **Step 3:** Comments. ABOUTME line 2 becomes: "Most use a server with no database; TestSmokeHealthz uses a private database cloned from the shared Postgres template." The test's doc comment (lines 22-27) says what the test does: it builds the handler on a migrated test database, pings that database's pool, and checks that `/healthz` answers 200 `{"status":"alive"}` and that `/metrics` answers 200. It keeps the sentence that the test is a coarse integration check. It drops the claim that the Prometheus handler is operational, which is false (the main router serves the SPA fallback at `/metrics`, `metrics_server_test.go:16-44`), and the out-of-date sentence about what "Phase 1 will add". Do NOT touch other comments.
- [x] **Step 4 (break test):** Temporarily change `healthzHandler` (`internal/api/server.go:591`) to write `"dead"` in place of `"alive"`. Run `TestSmokeHealthz` alone (label `api-u2-break-smoke`). Expected: `STATUS: FAIL` with `GET /healthz: got status "dead", want "alive"`. Quote that line in the PR body. Restore with `git checkout -- internal/api/server.go`, confirm `git status --short` shows only this phase's files.
- [x] **Step 5:** Run `TestSmokeHealthz` and `TestSmokeHealthzNilDB` (label `api-u2-smoke`). Expected: `STATUS: PASS`. **Deviation:** `TestSmokeHealthz` passed in the after-run of Task 1.4 (`api-u2-after`), so it was not run again on its own; `TestSmokeHealthzNilDB`, unchanged, ran alone after the PR review: `STATUS: PASS`, log `20261214T074432Z-api-u2-smoke-nildb.jsonl`.

Do NOT: change any other test in `smoke_test.go` (that is Phase 3); add helpers; change `internal/testutil`.

### Task 1.3: `t.Parallel()` for the eight registry non-writers

**Files:** Modify `internal/api/feeds_test.go`.

- [x] **Step 1:** Add `t.Parallel()` as the first statement of `TestAdminFeeds_ListWithSeededData`, `_ListEmptyDB`, `_TriggerFeed`, `_TriggerEPSS`, `_TriggerUnknownFeed`, `_TriggerAlreadyPending`, `_RequiresAuth`, `_NonSiteAdmin_403`.
- [x] **Step 2:** Give `TestAdminFeeds_RegisteredGenericFeedVisible` and `TestAdminFeeds_TriggerRegisteredGenericFeed` a doc comment saying the test registers a feed in the process-wide registry and resets it in cleanup, so it does not run in parallel: run beside another test it could register the feed twice or clear that test's registration, and a parallel test that lists feeds would see the extra one. Style as in `ai_test.go:1091-1095`.
- [x] **Step 3:** Run the ten feeds tests with `--count 3` (label `api-u2-feeds-count3`), so the parallel readers overlap each other and the writers run three times. Expected: `STATUS: PASS`. The runner reports one case per name with the worst status, so also confirm three terminal `pass` events per name in the raw log: `grep -c '"Action":"pass".*"Test":"TestAdminFeeds_ListEmptyDB"' <log>` gives 3, and the same for each name. This run is separate from the timing comparison.

BEFORE marking this task complete:
If any test assertion races, flakes, or fails nondeterministically, the
fix is deterministic synchronization — NOT assertion removal or weakening.
If synchronization cannot make the assertion pass reliably, STOP and
raise to the dispatching agent. Do not ship a weaker test.

Do NOT: change any assertion; make the two writers parallel; add a lock or a registry helper; change `internal/ingest`.

### Task 1.4: After-measurement, lint, PR

- [x] **Step 1:** Rerun the eleven names exactly as in Task 1.1 (label `api-u2-after`). Record the time between the before-run and this run (the plan review lies between them) and what else held DB slots (`test-targeted slots`). The reference is the before-run at the branch base (`api-u2-before-base`, see the deviation in Task 1.1); do not repeat it only to be closer in time. Recorded: the two runs started 3 min 16 s apart, both DB slots free each time.
- [x] **Step 2:** `test-targeted diff-cases --before <before log> --after <after log>`. Expected: `STATUS: SAME`.
- [x] **Step 3:** PR table, one row per name: before and after status, elapsed, and serial or parallel (a `pause` event means parallel). Expected: one parallel test before, nine after. State the loop assertions that a case diff cannot show: `ListWithSeededData` still checks the NVD and KEV rows (`feeds_test.go:122-149`), and `ListEmptyDB` still checks every known feed (`:183-191`). Explain the startup shift: before the change `ListWithSeededData`, the first serial test, carries the shared container start; after it, the first serial writer will. Report package elapsed and `WALL` (which includes compilation) for both runs. The sub-second `TestSmokeHealthz` is an expectation, not an acceptance threshold. Do not claim a package-level saving: the runs hold eleven tests, not the package.
- [x] **Step 4:** `golangci-lint run --allow-parallel-runners ./internal/api/...`. Expected: no issues.
- [x] **Step 5:** Commit and push per "Commits per phase"; open the PR to `dev` titled `test(api): smoke test on the shared database, feeds non-writers in parallel`, body per "Per PR" above, with the reason per feeds test for serial or parallel.
- [x] **Step 6:** Astra PR review (at most three rounds; it may be skipped only if Astra already reviewed exactly that diff, and the body says so). Report the PR to the orchestrator.

## Phase 2 — API-U6f: middleware assertions

**Execution Status:** ✅ SHIPPED at `52eb7ef6` and `11e4d7a7` on 2026-12-14 (PR #468 merged at `07292c55`). Claimed 2026-12-14T20:27Z on branch `claude/test-audit-api-u6f`, base `origin/dev` `c11efe56`, after PR #409 merged at `b4610e38`. The API-key wait's deadline was fixed after the PR review. #409 had changed none of the five targets; their line numbers moved (see Deviations).

Earlier banner: ⏸ DEFERRED pending PR #409 (device-bound sessions) merging into `dev`, because it edited `middleware_auth_test.go` and `middleware_site_admin_test.go`.

Starts after Phase 1's PR has merged; it merged as `ac04f2da` (PR #347), recorded in the Phase 1 banner and table by the handoff commit on 2026-12-14. Branch `claude/test-audit-api-u6f`, cut from `origin/dev` once #409 has merged.

Files:
- `internal/api/middleware_auth_test.go`
- `internal/api/middleware_site_admin_test.go`
- `internal/api/scim_audit_test.go`: Task 2.5, added by the orchestrator on 2026-12-14.

Check the holds for all three before starting. At 2026-12-14 ~10:55 UTC, PR #409 (device-bound browser sessions) changed `middleware_auth_test.go` and `middleware_site_admin_test.go` (and `server_test.go`, Phase 3), and the `IssueAccessToken` signature (`internal/auth/jwt.go:80`). This phase starts only after #409 merges, unless the orchestrator sequences it otherwise. Then re-read every signature and recount the selection on the branch base.

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §11 (security enforcement) and §16

Line numbers below are from `origin/dev` at `7314228e`; re-read each before editing.

### Task 2.0: Affected tests and before-run

- [x] **Step 1: selection.** List every top-level test that reaches `newAuthTestServer`, directly or through any helper that calls it, plus `TestSCIMAudit_*`. From the worktree root, with the source walk below (110 names at `7314228e`, Astra turn 20: 98 reaching `newAuthTestServer`, 11 `TestSCIMAudit_*`, 1 control; recount here). Run it with the runner's `--run-file`, invoking the runner as `dev/test-suite-audits/2026-12-14/README.md` gives it. Write the names to `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u6f-names.txt` and freeze them for the before and after runs.

```powershell
@'
from pathlib import Path
import re, sys
calls = {}
for f in Path("internal/api").glob("*_test.go"):
    for m in re.finditer(r"^func (?:\([^\n]*?\) )?(\w+)\(.*?^}", f.read_text(encoding="utf8"), re.M | re.S):
        calls[f.name, m[1]] = set(re.findall(r"\b(\w+)\s*\(", re.sub(r"//.*", "", m[0])))
seen = {"newAuthTestServer"}
while more := {n for (_, n), refs in calls.items() if refs & seen} - seen:
    seen |= more
names = {n for (f, n) in calls if n in seen and n.startswith("Test")}
names |= {n for (f, n) in calls if f == "scim_audit_test.go" and n.startswith("Test")}
names.add("TestRoleRecompute_SingleGroup")
print(*sorted(names), sep="\n")
print(len(names), file=sys.stderr)
'@ | python -B -X utf8 - | Set-Content -Encoding utf8 C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api/api-u6f-names.txt
```

- [x] **Step 2:** Run the list before any edit (label `api-u6f-before`). Expected: `STATUS: PASS`. Tests in held files are only run, not changed.

### Task 2.1: `newAuthTestServer` fails on a `NewServer` error

**Files:** `internal/api/middleware_auth_test.go:54-65`.

- [x] **Step 1:** Replace both `srv, _ = NewServer(...)` (`:59`, `:61`) with a checked error, `t.Fatalf("NewServer: %v", err)`, before `t.Cleanup(srv.Close)` is registered. The store is nil when `db` is nil, as now.
- [x] **Step 2 (break test):** Temporarily set `TrustedProxies: "not-a-cidr"` in the helper's config (`internal/config/config.go:145`). `parseTrustedProxies` refuses it (`ratelimit.go:100-109`), and `NewServer` returns the error (`server.go:93-96`).
  - Run `TestRequireAuthenticated_NoCredentials_401` (label `api-u6f-break-newserver`).
  - Expected: `STATUS: FAIL`, with a line containing `NewServer:` and `TRUSTED_PROXIES`. The code on `origin/dev` would panic on a nil server instead. Quote the line.
  - Undo only the temporary config edit with the Edit tool, so the checked error stays, and confirm with `git diff`.

### Task 2.2: The cookie fallback in `TestRequireAuthenticated_AuthHeaderNoBearerPrefix`

**Files:** `internal/api/middleware_auth_test.go:233-` (the test).

Current behaviour: a `Basic` Authorization header and no cookie answer 401. An immediate refusal of any non-Bearer header would give the same 401 (`middleware_auth.go:54-69,96-98`), so the test cannot tell the two apart.

- [x] **Step 1:** Two named subtests under the same top-level test:
  - `no_cookie`: the current case and assertion, unchanged (401).
  - `valid_cookie`: the same `Basic` header plus a valid `access_token` cookie. Build the user and token as the existing passing middleware test does (`middleware_auth_test.go:88-125`).
    - The wrapped handler records the user ID it finds in the request context and answers 200.
    - Call the handler synchronously with `handler.ServeHTTP(rec, req)` on an `httptest.NewRecorder()`, as at `middleware_auth_test.go:393-399`, so no variable is shared between a server goroutine and the test goroutine.
    - Assert 200, that the handler ran, and that the user ID is the test user's.
- [x] **Step 2 (break test):** Temporarily make `RequireAuthenticated` refuse any non-empty Authorization header that is not `Bearer` (`middleware_auth.go:54`).
  - Run the test (label `api-u6f-break-bearer`).
  - Expected: `valid_cookie` fails on the 401, and `no_cookie` passes. Quote it.
  - Restore with `git checkout -- internal/api/middleware_auth.go`; that file has no other changes.

### Task 2.3: `TestRequireSiteAdmin_UnknownUser_500` selects its own record

**Files:** `internal/api/middleware_site_admin_test.go:248-` (the test).

Current: it captures the default logger as text and checks `strings.Contains` over the whole buffer. A leftover goroutine of an earlier test could satisfy that (`dev/testing-pitfalls.md` §16).

- [x] **Step 1:** Capture as `testutil.JSONLog`.
  - In the wrapping handler, add `ctx = logpkg.Enrich(ctx, "request_id", t.Name())` (`internal/log/context.go:23-28`).
  - Replace the `Contains` check with `logs.JSONRecords(t, "request_id", t.Name())` and assert:
    - exactly one record;
    - `level` is `ERROR`;
    - `msg` is `check site admin` (`middleware_site_admin.go:28-32`);
    - `record["user_id"] == fakeUserID.String()`: a decoded JSON value is a string, as at `log_middleware_test.go:93`.
  - Keep the 500 assertion and the serial run. Remove the `strings` import if nothing else uses it.
- [x] **Step 2 (break test):** Temporarily change the message at `middleware_site_admin.go:28-32`.
  - Run the test (label `api-u6f-break-sitelog`).
  - Expected: `STATUS: FAIL` on the message assertion. Quote it.
  - Restore with `git checkout -- internal/api/middleware_site_admin.go`.

### Task 2.4: `TestRequireAuthenticated_APIKey_Valid` waits for and asserts the last-used update

Added by the orchestrator on 2026-12-14. `RequireAuthenticated` updates the key's `last_used_at` in a goroutine that nothing waits for, and discards the error (`middleware_auth.go:153-157`).
- The test (`middleware_auth_test.go:154-`) can return before that write finishes, and nothing asserts it.
- Production code stays unchanged; the orchestrator records it for Sam as a product question.
- Only this test, whose subject is API-key authentication, changes. The many other tests that merely use an API key are left as they are.

- [x] **Step 1:** Keep the key's ID from `db.CreateAPIKey` (it is discarded now).
  - Before the request, read the key with `db.GetOrgAPIKey(ctx, org.ID, key.ID)` (`internal/store/apikey.go:45-58`; precedent `internal/store/apikey_test.go:310-344`). Fail at once on an error or a missing row, then require `LastUsedAt` NULL.
  - After the response and the existing assertions, poll the same read every 20 ms until `LastUsedAt` is non-NULL, under a 5 s deadline, with a timeout context for the reads themselves. Fail at once on an error or a missing row; only a NULL timestamp polls again. If the deadline passes, fail with `t.Fatalf` naming it.
  - The NULL-to-non-NULL change shows this request caused the update. Make no Go-clock freshness comparison.
  - This waits for the committed update to become visible; it does not join the goroutine. It also keeps the write inside the test, before the database is closed.
- [x] **Step 2 (break test):** Temporarily remove the whole asynchronous update block (`middleware_auth.go:153-157`, the `go func() { … }()`). Removing only the call would leave `bgCtx` unused and fail to compile.
  - Run the test (label `api-u6f-break-lastused`).
  - Expected: the existing response and identity assertions pass, and the receipt deadline is the only failure.
  - Restore with `git checkout -- internal/api/middleware_auth.go`.

### Task 2.5: The SCIM audit fixture waits for its audit writes

Added by the orchestrator on 2026-12-14. The fixture (`internal/api/scim_audit_test.go:30-100`) creates `aw := audit.NewWriter(...)` (`:66`). `audit.Writer.Log` writes in a goroutine (`internal/audit/writer.go:45-80`), and only the tests that call the env's flush helper (`:135`) wait for it. A provisioning test that does not can leave an audit write running after its database is closed.

- [x] **Step 1:** In the fixture, right after `aw` is created, register `t.Cleanup(aw.Flush)`. Cleanups run last-registered first, so this runs after the server and listener cleanups (registered later) and before the database's (registered earlier, by `NewTestDB`). Add a comment saying so.
- [x] **Step 2 (break test):** With `TestSCIMAudit_UserProvisionedSecurityEvent` (`scim_audit_test.go:349-371`), which provisions a user and waits for security events but never queries audit entries:
  - Temporarily add a short sleep at the start of the audit writer's goroutine (`internal/audit/writer.go`).
  - In the fixture, temporarily register an **asserting** cleanup immediately before `t.Cleanup(aw.Flush)`. Cleanups run last-registered first, so it runs after the flush.
  - That cleanup counts the fixture org's member-create audit entries through the store with a fresh bounded context, because `t.Context()` is cancelled during cleanup, and requires exactly one (`scim_users.go:371-380`). It must not call `env.queryAuditEntries`, which flushes the writer itself.
  - Run once without the permanent `t.Cleanup(aw.Flush)` (label `api-u6f-break-auditflush-without`): the count is 0 and the test FAILS. The observation cleanup then drains the writer itself (`aw.Flush()`) after asserting, so the delayed write does not reach a closed database.
  - Run once with it (label `api-u6f-break-auditflush-with`): the test passes.
  - Remove all the temporary code. Restore `writer.go` with `git checkout`.

### Task 2.6: Runs, lint, PR

- [x] **Step 1:** Run `api-u6f-names.txt` after the edits (label `api-u6f-after`).
  - `diff-cases` against `api-u6f-before`: expected `STATUS: DIFFERENT`, with exactly the two added subtests of `TestRequireAuthenticated_AuthHeaderNoBearerPrefix`, no removed case, and no status change.
  - `DIFFERENT` makes the tool exit 1. That exit code alone is not a failure: read the added list.
- [x] **Step 2:** `--count 3 --race` on the changed tests (label `api-u6f-race3`).
- [x] **Step 3:** Lint, commits per "Commits per phase", PR titled `test(api): strengthen middleware auth, site-admin log and SCIM audit assertions`, Astra PR review, CI, ready line.

## Phase 3 — API-U6b: smoke assertions

**Execution Status:** ✅ SHIPPED at `e7d3f3ea` and `9853b239` on 2026-12-14 (PR #478 merged at `59b2e36f`; CI passed every job on head `3d7b2003`). Claimed 2026-12-14T20:49Z (branch `claude/test-audit-api-u6b`, base `origin/dev` `07292c55`, the merge of Phase 2's PR #468, which contains PR #463). Tasks 3.0, 3.1, 3.2 (traversal only) and 3.3 were committed at `e7d3f3ea`, and the no-redirect fix from the PR review at `9853b239`, with race and lint. PR #478 (https://github.com/scarson/CVErt-Ops/pull/478) is open. The null-byte half of Task 3.2 was dropped (Deviations, Discoveries).

Starts after Phase 2's PR has merged. Branch `claude/test-audit-api-u6b`, cut from `origin/dev` then; its first commit records Phase 2's merge. Files: `internal/api/smoke_test.go`, `internal/api/server_test.go`.

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §2 (negative property testing), §11 and §16

Line numbers below are from `origin/dev` at `7314228e` (`smoke_test.go`: `TestPathTraversal_CVEEndpoint` `:339`, `TestNullByte_CVEEndpoint` `:364`, `TestMiddleware_RequestID_404` `:417`, `TestMiddleware_Recoverer_CVEPanic` `:442`; `server.go`: `r.Use(middleware.Recoverer)` `:245`, `return r` `:552`). Re-read each before editing. PR #369 has merged, so its `server.go` change is on the base.

### Task 3.0: Before-run

- [x] **Step 1:** Run `TestMiddleware_RequestID_404`, `TestPathTraversal_CVEEndpoint`, `TestNullByte_CVEEndpoint` and `TestMiddleware_Recoverer_CVEPanic` (label `api-u6b-before`). Expected: `STATUS: PASS`.

### Task 3.1: `TestMiddleware_RequestID_404` requests a real 404

Current behaviour: it requests `/does-not-exist`, which the SPA fallback serves (`server.go:545-550`, `spa.go:20-39`), and it checks only the request ID header.

- [x] **Step 1:** Request `/api/v1/does-not-exist`, which the API router answers with chi's not-found handler. The request ID middleware runs on the root router before routing (`server.go:231-239`). Assert 404 and a non-empty `X-Request-Id`. Update the failure message with the path.
- [x] **Step 2 (break test):** Temporarily change the path back to `/does-not-exist`. Expected: `STATUS: FAIL` on the 404 assertion. Restore with the Edit tool and confirm with `git diff`.

### Task 3.2: Path traversal and null byte reach the CVE handler

Current behaviour: a nil-store, unauthenticated server. The tests reject only 200, which the auth middleware already prevents, so the CVE handler never runs.

**The contract, decided before any run.** `GET /cves/{cve_id}` does not validate the ID's format. It looks the ID up and answers the 404 problem "CVE not found" when no stored CVE matches (`cves.go:521-542`). Neither request names a stored CVE, so both must answer 404 with a problem body that carries no CVE data and no file contents. Any of these is a product defect:
- a 200 for the null-byte request (the ID truncated and matched);
- a 500 (PostgreSQL refuses `\x00` in text, and the error becomes a 500);
- any body that carries file contents.

- [x] **Step 1:** Build the fixture in the parent test, outside any subtest, with every setup error fatal:
  - `db := testutil.NewTestDB(t)`;
  - `merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "mitre", "CVE-2021-44228"), "mitre")`. `dev/testing-pitfalls.md` §7 forbids raw CVE inserts;
  - a user with `db.MustCreateUser`;
  - an access token from `auth.IssueAccessToken`;
  - `api.NewServer(db.Store, &config.Config{JWTSecret: <secret>, Argon2MaxConcurrent: 5}, api.ServerDeps{})`, with `t.Cleanup(srv.Close)`.

  Each request carries the `access_token` cookie. Update the file's ABOUTME line 2, since more tests now use a database.
- [x] **Step 2:** Subtest `known_cve` in each test: `GET /api/v1/cves/CVE-2021-44228` answers 200 with `cve_id` `CVE-2021-44228`. This shows the fixture reaches the handler.
  - The positive control runs first.
  - If it fails, the parent test stops (`t.Run` returns false; `t.FailNow` in the parent) before the negative requests run.
- [x] **Step 3:** The two negative requests:
  - Traversal: `GET /api/v1/cves/..%2F..%2Fetc%2Fpasswd`.
  - Null byte: `GET /api/v1/cves/CVE-2021-44228%00injected`.

  For each, assert:
  - 404 and `Content-Type` `application/problem+json`;
  - a body that **decodes** as a problem document with `status` 404, a non-empty `title`, and `detail` exactly `CVE not found`, which shows the CVE handler answered (precedent: `key_scope_integration_test.go:318`);
  - a body that contains neither `CVE-2021-44228` field data nor `root:`.

  Update the existing explanatory comments of the two tests (`smoke_test.go:339-416` at `7314228e`; re-read) to the contract above.
- [x] **Step 4:** If a run gives anything else, stop.
  - Record the request, status and body in this plan's Discoveries, and report it to the orchestrator as a product defect (`CAMPAIGN.md` section 9).
  - Do not change the assertion to what the code does, and do not open a PR with a failing test. The orchestrator decides whether the defect fix comes first.
- [x] **Step 5 (break tests)**, one per test, each restored with the Edit tool:
  - Null byte: **dropped** with the null-byte half of Task 3.2 (Deviations); not run. Planned: temporarily request `/api/v1/cves/CVE-2021-44228` in the null-byte step. Expected: that step fails (200 with the record).
  - Traversal: temporarily request `/api/v1/cves/CVE-2021-44228` in the traversal step. Expected: that step fails.

### Task 3.3: The recoverer, tested for real, and the discover test named for what it does

Current behaviour: `POST /auth/discover` on a nil store answers 503 from an explicit nil check (`sso.go:594-597`). Nothing panics, so removing the recoverer changes nothing.

How chi's `Recoverer` behaves (v5.5.0, `go.mod`):
- It calls the request-scoped log entry's `Panic(v, stack)` and writes 500 (`middleware/recoverer.go:22-45`).
- chi exports `middleware.LogEntry`, whose methods are `Write` and `Panic`, and `middleware.WithLogEntry` (`middleware/logger.go:69-84`).
- `Server.Handler` returns the root router with `Recoverer` registered (`server.go:203-210,240-245,552`).
- `chi.Mux.Middlewares()` returns its stack (`mux.go:363-365`).

- [x] **Step 1:** New test `TestHandler_RecoversHandlerPanic` in `internal/api/server_test.go` (package `api`, DB-free, parallel).
  - Build a server with no store, with `t.Cleanup(srv.Close)`.
  - Take `router, ok := srv.Handler().(chi.Router)`, a checked type assertion; fail if not `ok`.
  - Wrap a handler that panics with a sentinel value in `chi.Chain(router.Middlewares()...)`.
  - Send one request through it with an `httptest.ResponseRecorder`. The request carries a recording log entry (a type implementing `Write` and `Panic`) via `middleware.WithLogEntry`.
  - Assert: status 500, and `Panic` called once with the sentinel and a non-empty stack.
  - Put a deferred `recover()` around the chain's `ServeHTTP` call only. It fails the test with "panic escaped the middleware chain", so a missing recoverer fails cleanly instead of crashing the binary.
- [x] **Step 2 (break test):** Temporarily remove `r.Use(middleware.Recoverer)` (`server.go:245`).
  - Run the new test (label `api-u6b-break-recoverer`).
  - Expected: `STATUS: FAIL` with the "panic escaped" line.
  - Restore with `git checkout -- internal/api/server.go`, and confirm the file matches the branch base.
- [x] **Step 3:** Rename `TestMiddleware_Recoverer_CVEPanic` to `TestAuthDiscover_NilStoreAnswers503AndServerStaysUp`.
  - Keep its requests and assertions. Correct its doc comment, its inline comments and its failure messages, which speak of a panic (`smoke_test.go:442-` at `7314228e`; re-read the comments and messages there).
  - Search for the old name first (`grep -rn TestMiddleware_Recoverer_CVEPanic --include='*.md' --include='*.go' .`), and update living documents that cite it, not old implementation-log entries.
  - The PR body carries the rename map line with full package-qualified case names. It notes that the rename moves the test from CI shard `^Test[J-Z]` to `^Test[A-I]` (a DB-free test of a few milliseconds).

### Task 3.4: Runs, lint, PR

- [x] **Step 1:** After the edits, run the four tests under their new names, the new subtests and `TestHandler_RecoversHandlerPanic` (label `api-u6b-after`).
  - `diff-cases --rename-map <tsv>` against `api-u6b-before`: expected `STATUS: DIFFERENT`, with only the added cases (the `known_cve` subtests and the new recoverer test), no removed case after the rename map, and no status change.
  - `DIFFERENT` exits 1. Read the added list; do not treat the exit code alone as a failure.
- [x] **Step 2:** `--count 3 --race` on the changed tests (label `api-u6b-race3`).
- [x] **Step 3:** Lint, commits per "Commits per phase", PR titled `test(api): smoke tests reach the code their names claim`, Astra PR review, CI, ready line.
