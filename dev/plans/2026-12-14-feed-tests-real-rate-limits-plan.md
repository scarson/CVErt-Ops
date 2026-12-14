# Feed tests without real rate-limit waits; EPSS DB tests in parallel: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, unit U-feed-1 (findings SD-50 to SD-53 of `dev/test-suite-audits/2026-12-14/inventory-internal-feed.md`).

**Goal:** Remove real rate-limiter waits from the `redhat`, `msrc` and `ghsa` tests, and let the EPSS database tests that do not capture the log run in parallel, without changing what any test asserts. Baseline cost (orchestrator's per-package runs): `redhat` 5.2 s of which 5.0 s is two golden tests on the 500 ms limiter; `msrc` 4.2 s, of which 3.0 s is the golden test and 2 × 1.0 s two unit tests on the 1 s limiter; `ghsa` 1.2 s, 1.0 s of it one unit test; `epss` 10.6 s, run one test at a time.

**Architecture:** In-package tests already replace an adapter's unexported `rateLimiter` with `rate.NewLimiter(rate.Inf, 1)` (`internal/feed/redhat/adapter_test.go:1242-1246`, `internal/feed/msrc/adapter_test.go:577`). The external golden tests (`package redhat_test`, `package msrc_test`) cannot reach the field, so a test-only `export_test.go` in each package gives them an unlimited adapter, as `internal/feed/epss/export_test.go` already exports a test helper. Because the golden tests then no longer run the production limiter, each adapter gets a unit test that pins the interval and burst `New` configures.

**Tech Stack:** Go 1.27, `golang.org/x/time/rate`, `testing` with `t.Fatalf`/`t.Errorf`.

**Decision record:** the orchestrator approved the golden-test change under Sam's overnight instruction, on condition that the production limiter configuration stays pinned by a unit test per adapter and that no golden test is deleted, skipped or has its fixtures or assertions changed (`dev/test-suite-audits/2026-12-14/DECISIONS.md`).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 5, STATUS OK); one correction (the Task 3.1 break test) applied. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 3/4 phases shipped; phase 4 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before timings | ✅ Shipped | — (runs only) | logs `store-data-ufeed1-before-<pkg>`, taken during plan review |
| 2 — Rate limits in `redhat`, `msrc`, `ghsa` | ✅ Shipped | `16bf5d9d` | 2026-12-14 |
| 3 — EPSS DB tests in parallel | ✅ Shipped | `16bf5d9d`, `ef6b97a1` | `ef6b97a1` strips the `apiKey` header (see Deviations) |
| 4 — Verification and PR | 🚧 In progress | — | PR #375 (https://github.com/scarson/CVErt-Ops/pull/375), branch `claude/feed-tests-real-rate-limits`; Astra PR review turn 6 clean |

### Deviations
- Phase 1: the before timings were taken during plan review, before any change, rather than as a separate step after it.
- Task 3.2: removing `t.Setenv` alone would let a developer's ambient `NVD_API_KEY` reach the fixture request. `ef6b97a1` wraps the fixture transport in `withoutNVDAPIKey` (`internal/feed/epss/golden_test.go`), which deletes the `apiKey` header on a clone of each request. The key still selects the adapter's 600 ms or 6 s interval, which does not matter for the one-page fixture (burst 1, first wait immediate).

### Discoveries
- _None._ The after run of `TestApply_GoldenFiles` took 1.81 s (`20261214T081234Z-store-data-ufeed1-after-epss`), with no 6 s wait, so the fetch makes one request.

## Rules for every task

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` (this project keeps it under `dev/`), sections 9 and 16.

The changed tests already pass; the TDD step for each change is: the test stays green, and the new pin tests fail when the production limiter changes (break test, restored with `git checkout -- <file>`).

Runs go through `test-targeted` only (`/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> ... --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`). The orchestrator asked for before-and-after timing per package, so the timing runs of the four packages use `--whole-package`; every other run names its tests.

Do NOT change any assertion of a golden test, any fixture under `testdata`, or any production file. Do NOT skip or delete a test.

BEFORE marking a task complete: run the task's tests; if an assertion races, fix the synchronization (the scoped lock query in Task 3.1 is exactly that), never weaken the assertion.

## Phase 1 — Before timings

**Execution Status:** ✅ SHIPPED (runs only, no commit) on 2026-12-14

`test-targeted go --whole-package` for `./internal/feed/redhat`, `./internal/feed/msrc`, `./internal/feed/ghsa`, `./internal/feed/epss`, each on `origin/dev` before any change, labels `store-data-ufeed1-before-<pkg>`. Record package elapsed and case counts. These logs are also the "before" case sets for `diff-cases`.

## Phase 2 — Rate limits in `redhat`, `msrc`, `ghsa`

**Execution Status:** ✅ SHIPPED at `16bf5d9d` on 2026-12-14

### Task 2.1 — `redhat`

- New `internal/feed/redhat/export_test.go` (`package redhat`, two ABOUTME lines): `func NewUnlimited(client *http.Client) *Adapter` returns `New(client)` with `rateLimiter` set to `rate.NewLimiter(rate.Inf, 1)`; its comment says it exists for the golden tests in `redhat_test`.
- `internal/feed/redhat/golden_test.go:70`: `redhat.New(client)` → `redhat.NewUnlimited(client)`. Nothing else in the file changes.
- New pin test in `internal/feed/redhat/adapter_test.go`: `TestNew_RateLimitIsOneRequestPer500ms`: `a := New(nil)`; `a.rateLimiter.Limit() == rate.Every(500*time.Millisecond)` and `a.rateLimiter.Burst() == 1`.

Break test: change `500*time.Millisecond` to `400*time.Millisecond` in `adapter.go:69`; the pin test fails.

### Task 2.2 — `msrc`

- New `internal/feed/msrc/export_test.go`, the same `NewUnlimited`.
- `internal/feed/msrc/golden_test.go:86`: `msrc.New(client)` → `msrc.NewUnlimited(client)`.
- `internal/feed/msrc/adapter_test.go`: after `adapter := New(client)` in `TestFetch_Success` (`:469`) and `TestFetch_CSAFHTTPError` (`:719`), set `adapter.rateLimiter = rate.NewLimiter(rate.Inf, 1)`, as the file's fixture at `:577` does.
- Pin test `TestNew_RateLimitIsOneRequestPerSecond`: `rate.Every(time.Second)`, burst 1.

Break test: `time.Second` → `500*time.Millisecond` in `adapter.go:67`.

### Task 2.3 — `ghsa`

- `internal/feed/ghsa/adapter_test.go:1103`: after `adapter := New(client)` in `TestFetch_OnePagePerCall`, set the unlimited limiter.
- Pin test `TestNew_RateLimitIsOneRequestPerSecond` beside `TestAdapterRateLimiterNonNil` (`:926`): `rate.Every(1*time.Second)`, burst 1.

Break test: `1*time.Second` → `2*time.Second` in `adapter.go:89`.

After completing this group:
Review the batch once from a perspective the tasks did not apply (does any remaining test in these packages still wait on a real limiter? `test-targeted timings` on the after logs answers it). Stop when a round finds nothing material.

## Phase 3 — EPSS DB tests in parallel

**Execution Status:** ✅ SHIPPED at `16bf5d9d` and `ef6b97a1` on 2026-12-14

### Task 3.1 — Scope the advisory-lock wait

`TestApply_WaitsForMergeAdvisoryLock` (`internal/feed/epss/apply_batch_integration_test.go:386-447`) waits for `count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`, which counts the whole Postgres server. The server is shared by the test binary, so once tests run in parallel another test's advisory wait (for example `TestApply_ConcurrentFirstIngestKeepsScore`'s merges) satisfies it before the apply under test is blocked, and the assertion that the score is still NULL then races. Scope the query to this test's database and the merge key of `CVE-2024-1001`, as `waitForAdvisoryWaiters` does (`internal/merge/reindex_integration_test.go:230-250`): `objsubid = 1`, `classid::bigint` and `objid::bigint` equal to the high and low 32 bits of `merge.CVEAdvisoryKey("CVE-2024-1001")`, `database = (SELECT oid FROM pg_database WHERE datname = current_database())`. The assertions do not change.

Break test: remove the batch path's `q.LockCVEAdvisoryKeys` call and its error check (`internal/feed/epss/adapter.go:375-377`); even one row goes through the batch path first, and `adapter.go:437` is only the per-row fallback (plan review). Expected failure: "Apply finished while the merge lock was held" (`apply_batch_integration_test.go`). Restore with `git checkout`.

### Task 3.2 — Parallel

- `t.Parallel()` in `TestApply_WaitsForMergeAdvisoryLock` and `TestApply_ConcurrentFirstIngestKeepsScore`, after their `testing.Short()` checks. Neither calls `captureWarnings` or `applyFile` (which captures, `apply_batch_integration_test.go:27-35`); both use `fileAdapter` directly.
- `internal/feed/epss/golden_test.go`: remove `t.Setenv("NVD_API_KEY", ...)` from `seedNVDForEPSS` (`:199`) and add `t.Parallel()` to `TestApply_GoldenFiles`. The NVD fixture is one page and a new burst-1 limiter lets its one request through at once (`internal/feed/nvd/adapter.go:78-95`), so the key changed no timing; it only forbade `t.Parallel`. The key's other effect, the `apiKey` header, is ignored by the fixture server. If the after run shows `TestApply_GoldenFiles` waiting (about 6 s), the fetch made a second request: stop and record it under Discoveries instead.
- Every other EPSS test stays as it is. The serial log-capturing tests finish before any parallel test resumes, so they keep the default logger to themselves.

After completing this group:
Review once from a perspective the tasks did not apply (does a now-parallel test write anything a serial capturing test reads?). Stop when a round finds nothing material.

## Phase 4 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 08:47Z (branch `claude/feed-tests-real-rate-limits`; steps 1-5 done)

1. After timings: `--whole-package` for the four packages, labels `store-data-ufeed1-after-<pkg>`. Expected: `redhat` about 0.2 s, `msrc` about 0.2 s, `ghsa` about 0.2 s, `epss` about 2 s less than before.
2. `test-targeted diff-cases --before <before log> --after <after log>` per package: no case removed, no status change; added only the three pin tests.
3. Break tests for the pin tests and Task 3.1, quoted in the PR body.
4. `golangci-lint run --allow-parallel-runners ./internal/feed/redhat/... ./internal/feed/msrc/... ./internal/feed/ghsa/... ./internal/feed/epss/...` clean.
5. Implementation-log entry; Astra review of the diff (at most three rounds).
6. PR to `dev`, title `test(feed): skip real rate-limit waits in feed tests; run EPSS DB tests in parallel`, body with before and after per package, case diffs, break tests, lint and review.
