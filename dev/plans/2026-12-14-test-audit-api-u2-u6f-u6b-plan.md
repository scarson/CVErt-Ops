# Test audit API-U2, API-U6f, API-U6b: smoke and feeds tests, middleware assertions — plan

**Goal:** Three small test-only units of the 2026-12-14 test-suite audit for `internal/api`, each its own PR:

- **API-U2.** Remove the second Postgres container that `TestSmokeHealthz` starts, and take the eight registry non-writers among the `TestAdminFeeds_*` tests out of the serial phase. Every test keeps its name and its assertions.
- **API-U6f.** Make `newAuthTestServer` fail on a `NewServer` error, make `TestRequireAuthenticated_AuthHeaderNoBearerPrefix` test the cookie fallback its name claims, and make `TestRequireSiteAdmin_UnknownUser_500` assert on its own log record.
- **API-U6b.** Make the smoke tests that cannot fail reach the code their names claim: `TestMiddleware_RequestID_404`, `TestPathTraversal_CVEEndpoint`, `TestNullByte_CVEEndpoint`. Add a real test of the panic recoverer, and rename `TestMiddleware_Recoverer_CVEPanic`, which never panics, to what it tests.

**Architecture:** Changes to test files of `internal/api` only: `smoke_test.go`, `feeds_test.go`, `middleware_auth_test.go`, `middleware_site_admin_test.go`, `server_test.go`. No production code, no `internal/testutil`. The three phases run one after another, each starting after the previous phase's PR has merged, because each updates this plan's Execution Status.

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

**Plan review:** Phase 1 ✅ COMPLETED 2026-12-14 — 2 rounds, terminating round independent (Astra, `gpt-6.3-astra`, cross-model); its last finding (the leftover pool cleanup) is applied. Phases 2-3: revised after round 2, round 3 pending before either is claimed.
**Overall:** Phase 1 implemented, measured and reviewed, PR open awaiting merge; Phases 2-3 not started.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — API-U2: `TestSmokeHealthz` on `NewTestDB`, feeds non-writers in parallel | 🚧 PR open, awaiting merge | `467898e5` | branch `claude/test-audit-api-u2`; PR #347 https://github.com/scarson/CVErt-Ops/pull/347; Astra PR review turn 5: ready |
| 2 — API-U6f: middleware assertions | ⬜ Not started | — | after Phase 1's PR merges |
| 3 — API-U6b: smoke assertions | ⬜ Not started | — | after Phase 2's PR merges |

### Deviations
- Task 1.1: the reference before-run is a rerun on the fast-forwarded branch base `23e5558c`, not the 07:21 UTC run (see the note in Task 1.1).
- Task 1.2 Step 5: `TestSmokeHealthz` was not rerun alone (it passed in the after-run); `TestSmokeHealthzNilDB` ran alone after the PR review (see the step).
- Plan review: independent cross-model rounds by the session's Astra collaborator (`codex-collab` session `cvert-testaudit-api`), not `plan-review-cycle`. The campaign rules forbid starting Claude subagents (`CAMPAIGN.md` section 11, "No further Claude agents"), and the orchestrator assigned the review to Astra. Round 1 (turn 3, API-U2 alone): eight findings, applied. Round 2 (turn 4, all three units): Phase 1 ready after one fix; Phases 2-3 revised (transitive test selection, positive-control identity, exact log assertion, a recoverer test through chi's request log entry, the malformed-input contract fixed before running, sequential phases).

### Discoveries
- _None yet._

## Context the executor needs

**Runner.** Every run goes through `test-targeted go --cwd <worktree root> --pkg ./internal/api --run <name>... --label <label> --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/api`. Never `go test` directly and never `--whole-package`. The worktree needs `web/dist` (`cp -r ../../../web/dist web/dist` from the worktree root if missing). In the runner's logs a `pause` event marks a **parallel** test; a top-level test without one ran serially.

**Codex slots.** Before each Astra turn, reserve a slot: `mkdir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/codex-slots/slot-1` (or `slot-2` if that fails; if both fail, wait), write `cvert-testaudit-api` into `<slot>/holder`, and `rm -r` the slot when the turn's STATUS line arrives, whatever the status.

**Before each phase:** `git fetch origin`, cut the phase's branch from `origin/dev`, and check `gh pr list --base dev --state open --json number,title,files` for the phase's files. None of the four files was claimed on 2026-12-14.

**Per PR (`CAMPAIGN.md` section 10):** targeted runs pass (status lines and log paths in the body); the case set before and after (`test-targeted diff-cases`), with any row loops inside a test stated; a break test where required; before-and-after timing for a performance fix; Astra review; `golangci-lint run --allow-parallel-runners ./internal/api/...` clean; an entry in `dev/implementation-log/` for each commit (`dev/implementation-log/README.md`); only the phase's files plus this plan and the log entries.

**Commits per phase:** (1) the test change and its implementation-log entry, committed with a pathspec that excludes this plan; (2) this plan, with the phase's banner and table naming the SHA of (1), and a separate implementation-log entry for that commit. After the PR merges, the merge SHA goes into the banner and table in the next phase's branch as its own commit with its own log entry, before that phase's work; for the last phase, in a small docs PR. The first commit of Phase 1 also adds this plan file itself (the plan has not been committed before), so Phase 1's commit (1) includes the plan with its banners at ⬜ and the plan's SHA-bearing update follows as commit (2).

## Phase 1 — API-U2: `TestSmokeHealthz` on `NewTestDB`, feeds non-writers in parallel

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T07:37Z (branch `claude/test-audit-api-u2`, tasks 1.1-1.4 implemented and measured, work at `467898e5`; after-run package elapsed 9.02 s against 15.38 s before, case set the same; Astra PR review turn 5: ready; PR #347 open, awaiting merge)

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

**Execution Status:** ⬜ NOT STARTED

Starts after Phase 1's PR has merged, so that this phase's plan update does not conflict with Phase 1's. Branch `claude/test-audit-api-u6f`, cut from `origin/dev` then. Files: `internal/api/middleware_auth_test.go`, `internal/api/middleware_site_admin_test.go`.

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §11 (security enforcement) and §16

### Task 2.0: Affected tests and before-run

- [ ] **Step 1:** List every top-level test that reaches `newAuthTestServer`, directly or through a fixture that calls it: `newWhoamiFixture` (`whoami_test.go:32-47`), `setupSecurityEventsTest` (`admin_security_events_test.go:61-80`), `newExpandAPIFixture` (`alert_events_expand_test.go:37-102`, also used by `alert_events_feed_test.go`), `newSecurityFixture` (`openapi_security_test.go:45-97`, also used by `check_test.go`), and `newCompleteCheckFixture` through it (`check_integration_test.go:53-55`). Build the list from the branch base with a command that maps each call line to its enclosing `func Test...` (Astra's PowerShell command in turn 4 of `cvert-testaudit-api` gave 94 names at `36c52358`; recount at the branch base). Add `TestRequireAuthenticated_AuthHeaderNoBearerPrefix` and `TestRequireSiteAdmin_UnknownUser_500`. Write the list to `runs/api/api-u6f-names.txt`.
- [ ] **Step 2:** Run the list before any edit (label `api-u6f-before`). Expected: `STATUS: PASS`. Files still held by other open PRs are only run, not changed.

### Task 2.1: `newAuthTestServer` fails on a `NewServer` error

**Files:** `internal/api/middleware_auth_test.go:54-65`.

- [ ] **Step 1:** Replace both `srv, _ = NewServer(...)` with a checked error, `t.Fatalf("NewServer: %v", err)`, before `t.Cleanup(srv.Close)` is registered. The store is nil when `db` is nil, as now.
- [ ] **Step 2 (break test):** Temporarily set `TrustedProxies: "not-a-cidr"` in the helper's config (`internal/config/config.go:145`; `parseTrustedProxies` refuses it, `ratelimit.go:100-109`, and `NewServer` returns the error, `server.go:93-96`). Run `TestRequireAuthenticated_NoCredentials_401` (label `api-u6f-break-newserver`). Expected: `STATUS: FAIL` with a line containing `NewServer:` and `TRUSTED_PROXIES`; the code on `origin/dev` would panic on a nil server instead. Quote the line. Undo only the temporary config edit (the checked error stays) and confirm with `git diff`.

### Task 2.2: The cookie fallback in `TestRequireAuthenticated_AuthHeaderNoBearerPrefix`

**Files:** `internal/api/middleware_auth_test.go:230-252`.

Current: a `Basic` Authorization header and no cookie answer 401, which an immediate refusal of any non-Bearer header would also give (`middleware_auth.go:54-67`).

- [ ] **Step 1:** Two named subtests under the same top-level test. `no_cookie`: the current case and assertion, unchanged (401). `valid_cookie`: the same `Basic` header plus a valid `access_token` cookie; the wrapped handler records the user ID it finds in the request context and answers 200; assert 200, that the handler ran, and that the user ID is the test user's. Build the user and token as the existing passing middleware test does (`middleware_auth_test.go:88-125`).
- [ ] **Step 2 (break test):** Temporarily make `RequireAuthenticated` refuse any non-empty Authorization header that is not `Bearer` (`middleware_auth.go:54`). Run the test (label `api-u6f-break-bearer`). Expected: `valid_cookie` fails on the 401; `no_cookie` passes. Quote it; restore with `git checkout -- internal/api/middleware_auth.go`.

### Task 2.3: `TestRequireSiteAdmin_UnknownUser_500` selects its own record

**Files:** `internal/api/middleware_site_admin_test.go:246-280`.

Current: it captures the default logger as text and checks `strings.Contains(buf.String(), "check site admin")` over the whole buffer (`:277`), which a leftover goroutine of an earlier test could satisfy (`dev/testing-pitfalls.md` §16).

- [ ] **Step 1:** Capture as `testutil.JSONLog`. In the wrapping handler (`:258-263`) add `ctx = logpkg.Enrich(ctx, "request_id", t.Name())` (`internal/log/context.go:23-28`). Replace the `Contains` check with `logs.JSONRecords(t, "request_id", t.Name())` and assert: exactly one record; `level` is `ERROR`; `msg` is `check site admin` (`middleware_site_admin.go:28-32`, `slog.ErrorContext`); `user_id` is the test's `fakeUserID`. Keep the 500 assertion and the serial run. Remove the `strings` import if nothing else uses it.
- [ ] **Step 2 (break test):** Temporarily change the message at `middleware_site_admin.go:28-32`. Run the test (label `api-u6f-break-sitelog`). Expected: `STATUS: FAIL` on the message assertion. Quote it; restore with `git checkout -- internal/api/middleware_site_admin.go`.

### Task 2.4: Runs, lint, PR

- [ ] **Step 1:** Run `api-u6f-names.txt` after the edits (label `api-u6f-after`). `diff-cases` against `api-u6f-before`: expected `STATUS: DIFFERENT` with exactly the two added subtests of `TestRequireAuthenticated_AuthHeaderNoBearerPrefix`, no removed case and no status change.
- [ ] **Step 2:** Lint, commits per "Commits per phase", PR titled `test(api): strengthen middleware auth and site-admin log assertions`, Astra PR review, report.

## Phase 3 — API-U6b: smoke assertions

**Execution Status:** ⬜ NOT STARTED

Starts after Phase 2's PR has merged (Phase 1 already touched `smoke_test.go`, and the plan updates are sequential). Branch `claude/test-audit-api-u6b`, cut from `origin/dev` then. Files: `internal/api/smoke_test.go`, `internal/api/server_test.go`.

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` §2 (negative property testing), §11 and §16

### Task 3.0: Before-run

- [ ] **Step 1:** Run `TestMiddleware_RequestID_404`, `TestPathTraversal_CVEEndpoint`, `TestNullByte_CVEEndpoint`, `TestMiddleware_Recoverer_CVEPanic` (label `api-u6b-before`). Expected: `STATUS: PASS`.

### Task 3.1: `TestMiddleware_RequestID_404` requests a real 404

Current (`smoke_test.go:448-467`): it requests `/does-not-exist`, which the SPA fallback serves (`server.go:541-544`, `spa.go:20-39`, and `smoke_test.go:210-221`, which shows that fallback), and checks only the request ID header.

- [ ] **Step 1:** Request `/api/v1/does-not-exist`, which the API router answers with chi's not-found handler (`server.go:539`; chi `mux.go:410-416`). The request ID middleware runs before routing (`server.go:231-239`). Assert 404 and a non-empty `X-Request-Id`. Update the failure message at `smoke_test.go:460` with the path.
- [ ] **Step 2 (break test):** Temporarily change the path back to `/does-not-exist`. Expected: `STATUS: FAIL` on the 404 assertion. Restore by redoing Step 1, confirm with `git diff`.

### Task 3.2: Path traversal and null byte reach the CVE handler

Current (`smoke_test.go:370-418`): a nil-store, unauthenticated server; the tests reject only 200, which the auth middleware already prevents, so the CVE handler never runs.

**The contract, decided before any run.** `GET /cves/{cve_id}` does not validate the ID's format. It looks the ID up and answers the 404 problem "CVE not found" when no stored CVE matches (`cves.go:490-501`). Neither request names a stored CVE, so both must answer 404 with a problem body that carries no CVE data and no file contents. A 200 for the null-byte request (the ID truncated and matched) or a 500 (PostgreSQL refuses `\x00` in text and the error becomes a 500) is a product defect. So is any body that carries file contents.

- [ ] **Step 1:** Build the fixture in the parent test, outside any subtest, with every setup error checked: `db := testutil.NewTestDB(t)`; `merge.Ingest(ctx, db.Store, testutil.GoldenPatch(t, "mitre", "CVE-2021-44228"), "mitre")` (MITRE needs no `t.Setenv`, `internal/testutil/seedcorpus.go:196-215`; `dev/testing-pitfalls.md` §7 forbids raw CVE inserts); a user with `db.MustCreateUser`; an access token from `auth.IssueAccessToken`; `api.NewServer(db.Store, &config.Config{JWTSecret: <secret>, Argon2MaxConcurrent: 5}, api.ServerDeps{})`. Each request carries the `access_token` cookie.
- [ ] **Step 2:** Subtest `known_cve` in each test: `GET /api/v1/cves/CVE-2021-44228` answers 200 with `cve_id` `CVE-2021-44228`. It shows the fixture reaches the handler.
- [ ] **Step 3:** Traversal: `GET /api/v1/cves/..%2F..%2Fetc%2Fpasswd`. Null byte: `GET /api/v1/cves/CVE-2021-44228%00injected`. Assert 404, `Content-Type` `application/problem+json`, and a body that contains neither `CVE-2021-44228` field data nor `root:`.
- [ ] **Step 4:** If a run gives anything else, stop. Record the request, status and body in this plan's Discoveries and report it to the orchestrator as a product defect (`CAMPAIGN.md` section 9). Do not change the assertion to what the code does, and do not open a PR with a failing test. The orchestrator decides whether the defect fix comes first.
- [ ] **Step 5 (break test):** For the null-byte test, temporarily request `/api/v1/cves/CVE-2021-44228` in the null-byte step. Expected: that step fails (200 with the record). Restore, confirm with `git diff`.

### Task 3.3: The recoverer, tested for real, and the discover test named for what it does

Current (`smoke_test.go:469-511`): `POST /auth/discover` on a nil store answers 503 from an explicit nil check (`sso.go:594-597`); nothing panics, and removing the recoverer changes nothing.

chi's `Recoverer` (v5.5.0, `go.mod:13`) first looks for a request-scoped log entry and, when there is one, calls its `Panic(v, stack)` method; it writes to stderr only when there is none (`middleware/recoverer.go:32-40,51-66`). chi exports `middleware.LogEntry` and `middleware.WithLogEntry` (`middleware/logger.go:67-84`). `Server.Handler` returns the chi router with `Recoverer` registered (`server.go:203-210,245,546`), and `chi.Mux.Middlewares()` returns its middleware stack (`mux.go:363-365`).

- [ ] **Step 1:** New test `TestHandler_RecoversHandlerPanic` in `internal/api/server_test.go` (package `api`, DB-free, parallel). Build a server with no store, take its router from `srv.Handler()`, wrap a handler that panics with a sentinel value in `chi.Chain(router.Middlewares()...)`, and send a request through it with an `httptest.ResponseRecorder` whose request carries a recording `middleware.LogEntry` (`middleware.WithLogEntry`). Assert: status 500; the log entry's `Panic` was called once with the sentinel and a non-empty stack. Guard with a deferred `recover()` that fails the test with "panic escaped the middleware chain", so a missing recoverer fails cleanly instead of crashing the binary.
- [ ] **Step 2 (break test):** Temporarily remove `r.Use(middleware.Recoverer)` (`server.go:245`). Run the new test (label `api-u6b-break-recoverer`). Expected: `STATUS: FAIL` with the "panic escaped" line. Restore with `git checkout -- internal/api/server.go`.
- [ ] **Step 3:** Rename `TestMiddleware_Recoverer_CVEPanic` to `TestAuthDiscover_NilStoreAnswers503AndServerStaysUp`. Keep its requests and assertions; correct its doc comment, its inline comments and its failure messages, which speak of a panic (`smoke_test.go:479-480,498,505,511`). Search for the old name first (`grep -rn TestMiddleware_Recoverer_CVEPanic --include='*.md' --include='*.go' .`) and update living documents that cite it, not old implementation-log entries. The PR body carries the rename map line with full package-qualified case names, and notes that the rename moves the test from CI shard `^Test[J-Z]` to `^Test[A-I]` (a DB-free test of a few milliseconds).

### Task 3.4: Runs, lint, PR

- [ ] **Step 1:** After the edits, run the four tests under their new names, the new subtests and `TestHandler_RecoversHandlerPanic` (label `api-u6b-after`). `diff-cases --rename-map <tsv>` against `api-u6b-before`: expected `STATUS: DIFFERENT` with only the added cases (the `known_cve` subtests and the new recoverer test), no removed case after the rename map, no status change.
- [ ] **Step 2:** Lint, commits per "Commits per phase", PR titled `test(api): smoke tests reach the code their names claim`, Astra PR review, report.
