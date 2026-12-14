# Ingest tests in parallel with the shared log capture; one merge ingest helper: implementation plan

> **For Claude:** executed in the session that wrote it (the `store-data` session of the 2026-12-14 test-suite audit). One PR to `dev`, units U-ingest-1 (findings SD-40, SD-41, SD-42 of `dev/test-suite-audits/2026-12-14/inventory-internal-ingest.md`) and U-merge-1 (the in-package part of SD-32, and SD-35, of `dev/test-suite-audits/2026-12-14/inventory-internal-merge.md`). The orchestrator allowed the two units to share a plan, a review and a PR.

**Goal:** In `internal/ingest`, let every test that neither replaces the default logger nor changes the feed registry run in parallel (SD-40), replace the package's own log capture with `testutil.CaptureDefaultLog` (SD-41), and fold the four `TestBackoffDuration_*` functions into one table (SD-42). In `internal/merge`, keep one "ingest or fail" helper instead of two (SD-32, in-package part) and replace the `boolPtr` helper with `new(expr)`, deleting the unused `strPtr` (SD-35). No production code changes, and no assertion is weakened.

**Architecture:** Go runs every serial top-level test of a binary before it resumes any test paused in `t.Parallel`. So the tests that replace the process-wide `slog` default (13 of them) and the four feed-registry tests stay serial, and all of them finish before a parallel test can log or read the registry. `testutil.CaptureDefaultLog` (`internal/testutil/logcapture.go:91`) enforces that its caller is serial through `t.Setenv`, which the local `captureLogs` (`internal/ingest/handler_test.go:372-381`) only asks for in a comment. `internal/ingest` already imports `internal/testutil`, so no import cycle is involved.

**Tech Stack:** Go 1.27 (`new(expr)` exists since Go 1.26), `testing`, `internal/testutil`.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by the area's Astra collaborator (`codex-collab` `cvert-testaudit-store-data`, turn 7, STATUS OK); three corrections applied (Task 2.1b for the log checks that could not fail, the rename-map format and expected diff result, the pinned before commit and the loop rows) and two import notes added to Tasks 2.1 and 3.1. `plan-review-cycle` was not run: CAMPAIGN.md section 11 forbids starting Claude subagents and section 8 names Astra as the plan reviewer.
**Overall:** 3/4 phases shipped; phase 4 in progress (PR to `dev`).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before runs | ✅ Shipped | — (runs only) | `20261214T090155Z-ingest-before` (61 cases), `20261214T090209Z-merge-u1-before` (72 cases) |
| 2 — `internal/ingest` | ✅ Shipped | `1aa1d316` | 2026-12-14 |
| 3 — `internal/merge` | ✅ Shipped | `1aa1d316` | 2026-12-14 |
| 4 — Verification and PR | 🚧 In progress | — | PR #388 (https://github.com/scarson/CVErt-Ops/pull/388), branch `claude/ingest-merge-test-cleanup`; Astra PR review turn 8 clean |

### Deviations
- Task 2.1b was added by the plan review, before execution; it is part of the plan, not a deviation from it. No other deviation.

### Discoveries
- Timing: no clear package-level saving in `internal/ingest` (before 10.31, 9.07, 7.68 s; after 8.33, 7.93, 7.78 s); container start dominates. Details in `dev/implementation-log/2026-12-14T0913Z-ingest-tests-parallel-shared-log-capture-one-merge-helper.md`.

## Scope and what stays out

- In: the files named in each task. Out: SD-33 (one database for the six source-order permutations in `range_data_integration_test.go`, medium risk, stays in U-merge-2), the rest of SD-32 (a shared `TestDB.MustIngest`, which needs a testutil helper from the `infra` session and touches most `internal/merge` and `internal/store` test files), and `redirectTransport` in `handler_archive_test.go` (not a finding).
- `f64Ptr` stays: `new(7)` has type `*int`, so its 23 calls, several with integer-valued literals, would each need a conversion. SD-35 names only `strPtr` and `boolPtr`.
- No production file changes. The break tests in Phase 2 edit `internal/ingest/handler.go` and `internal/ingest/epss.go` and are restored with `git checkout --` before the next run.

## Rules for every task

BEFORE starting work:
1. Invoke /superpowers:test-driven-development
2. Read `dev/testing-pitfalls.md` (this project keeps it under `dev/`), section 16 (log capture in parallel test binaries).

These are refactors of passing tests. The TDD step for each change is: the tests stay green, and where a change introduces a new shape (the backoff table) or a new observer (`CaptureDefaultLog`), a break test in production code turns it red and is restored.

Runs go through `test-targeted` only: `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> (--run <name> | --run-file <file>) --log-dir C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/store-data`. Name every test; never `go test` directly.

Do NOT change what any test asserts, delete a test, or skip one. If an assertion races after `t.Parallel`, the fix is synchronization or leaving that test serial with a comment naming the shared state, never a weaker assertion.

BEFORE marking a task complete: run the task's tests and confirm green.

## Phase 1 — Before runs

**Execution Status:** ✅ SHIPPED (runs only, no commit) on 2026-12-14

1. Write `ingest-names-before.txt`: every top-level test in `internal/ingest` (51, from `grep -hoE '^func Test[A-Za-z0-9_]+' internal/ingest/*_test.go`, without `TestMain`). Run it on the branch before any change, label `ingest-before`. This is the package's whole test set, run by name, and is both the timing and the case-set baseline.
2. Write `merge-names-u1.txt`: every top-level test in `kev_fields_integration_test.go`, `match_inputs_integration_test.go` and `resolve_test.go`. Run it, label `merge-u1-before`.
3. Run the ingest set a second time later, alternating with the after runs (Phase 4), because a single run on this host varies with other sessions' load (`dev/test-suite-audits/2026-12-14/wave-1-timings.md`).

## Phase 2 — `internal/ingest`

**Execution Status:** ✅ SHIPPED at `1aa1d316` on 2026-12-14

### Task 2.1 — Shared log capture (SD-41)

Files: `handler_test.go`, `handler_deadline_test.go`, `handler_archive_test.go`, `epss_test.go`.

- Replace each of the 13 `captureLogs(t)` calls (`epss_test.go:123,213,240`, `handler_archive_test.go:115`, `handler_deadline_test.go:137,168,345`, `handler_test.go:386,420,786,813,899,919`) with `testutil.CaptureDefaultLog(t, testutil.TextLog, nil)`. Where the result is used, keep the variable name `logBuf`; `*testutil.CapturedLog` has `String()`, so the `strings.Contains(logBuf.String(), ...)` checks do not change.
- Delete `captureLogs` and its comment (`handler_test.go:372-381`), and the `bytes` and `log/slog` imports if nothing else in the file uses them.
- Three calls are inside subtests (`handler_deadline_test.go:137,345`, `handler_test.go:899`). Their parents are serial and the subtests do not call `t.Parallel`, so `t.Setenv` inside `CaptureDefaultLog` is allowed. Do NOT add `t.Parallel` to those parents or subtests.
- The substring checks stay as they are. Section 16's per-record selection is for a capture that a parallel test could write into; here every parallel test is paused while a capturing test runs.

Break test: change the message `"feed sync state write failed on success path"` (`internal/ingest/handler.go:366`) and `"epss sync state write failed on success path"` (`internal/ingest/epss.go:97`). Expected: `TestFeedHandler_SyncStateFailOnSuccess_ReturnsError` and `TestEPSSHandler_SyncStateFailOnSuccess_ReturnsError` fail with "expected log message about sync state failure". This shows the shared capture still sees the handler's records. Restore with `git checkout -- internal/ingest/handler.go internal/ingest/epss.go`.

### Task 2.1b — Error detail on the same log record (plan review)

Three checks look for a message and its error detail as two independent substrings of the whole buffer, and one of them cannot fail: in `TestFeedHandler_RealtimeEval_ErrorDoesNotFailIngest` the evaluator's error text `"evaluation failed"` is part of the message `"realtime alert evaluation failed"` itself, so removing the logged `error` attribute (`internal/ingest/handler.go:224-228`) still passes.

- Add `logLine(t *testing.T, logs *testutil.CapturedLog, msg string) string` to `handler_test.go`: it returns the one captured text line containing `msg` and fails the test (`t.Fatalf`, printing the buffer) when no line or more than one line contains it. ABOUTME is not needed (the file has one).
- `TestFeedHandler_RealtimeEval_ErrorDoesNotFailIngest`: the evaluator returns `fmt.Errorf("evaluator unavailable")`; assert `logLine(t, logBuf, "realtime alert evaluation failed")` contains `"evaluator unavailable"`.
- `TestFeedHandler_RealtimeEval_SkippedWhenPreMergeReadFails`: assert the line for `"pre-merge hash read failed"` contains `"connection reset"`.
- `TestFeedHandler_AdapterCloseError_LoggedNotReturned`: assert the line for `"feed adapter close failed"` contains `"access denied"`.

Break test: delete the `"error", evalErr,` attribute at `handler.go:224-228`. Expected: `TestFeedHandler_RealtimeEval_ErrorDoesNotFailIngest` fails, naming the missing detail. Restore with `git checkout -- internal/ingest/handler.go`.

### Task 2.2 — Backoff table (SD-42)

File: `handler_test.go:624-652`.

Replace the four functions with one `TestBackoffDuration` holding four named subtests, in this order and with these assertions:
- `negative_input`: `backoffDuration(-1)` is not negative.
- `zero`: `backoffDuration(0) == 30*time.Second`.
- `one`: `backoffDuration(1) == 60*time.Second`.
- `capped`: `backoffDuration(20) == backoffDuration(10)`.

Keep the two existing comments (negative input from DB corruption; the cap at 10 failures). The test and each subtest call `t.Parallel()`. A table of `{name, check func(t)}` or four plain `t.Run` blocks are both acceptable; use four `t.Run` blocks, because the cases have two different assertion shapes and a table would need a function field anyway.

Break test: change the 30-second base in `backoffDuration` (`internal/ingest/handler.go:415`) to 31 seconds. Expected: `TestBackoffDuration/zero` and `TestBackoffDuration/one` fail. Restore with `git checkout -- internal/ingest/handler.go internal/ingest/epss.go`.

### Task 2.3 — Parallel (SD-40)

Add `t.Parallel()` as the first statement of these 26 tests (the backoff table from Task 2.2 is the 27th):

- `epss_test.go`: `TestEPSSHandler_Success`, `TestEPSSHandler_Error`, `TestEPSSHandler_FailurePreservesLastSuccess`, `TestEPSSHandler_PassesCursorToApply`.
- `handler_deadline_test.go`: `TestFeedHandler_NearDeadlineWithPagesLeft_StopsAndContinues`, `TestFeedHandler_RunEndsNearDeadline_RecordsSuccess`, `TestFeedHandler_EmptyPageWithChangingCursor_EndsRun`.
- `handler_test.go`: `TestFeedHandler_Success`, `TestFeedHandler_LastPageStopsFetching`, `TestFeedHandler_FetchError`, `TestFeedHandler_FailurePreservesLastSuccess`, `TestFeedHandler_MidPaginationError`, `TestFeedHandler_MidPageCursorPersist`, `TestFeedHandler_MidPageCursorPersist_PreservesFailureTracking`, `TestFeedHandler_UnknownFeed`, `TestFeedHandler_RealtimeEval_CalledOnHashChange`, `TestFeedHandler_RealtimeEval_CalledWhenOnlyMatchInputsChange`, `TestFeedHandler_RealtimeEval_NotCalledWhenHashUnchanged`.
- `scheduler_test.go`: `TestScheduler_EnqueuesNeverSyncedFeeds`, `TestScheduler_SkipsNotYetDueFeeds`, `TestScheduler_EnqueuesDueFeeds`, `TestScheduler_SkipsAlreadyPendingFeeds`, `TestScheduler_SkipsPausedFeed`, `TestScheduler_RunsResumedFeed`, `TestScheduler_SkipsPausedFeedEvenWithBackoff`, `TestScheduler_SkipsFeedsInBackoff`.

Stay serial: the 13 tests that capture the log (Task 2.1) and the four registry tests in `feeds_test.go` (`TestRegisterFeed`, `TestIsReservedSourceName_DoesNotIncludeRegistered`, `TestAllFeedNames`, `TestResetRegistry`; each restores the registry with `ResetRegistry` in cleanup).

Checked shared state (do not re-derive, but stop if the code differs):
- No test assigns a package variable. The package's variables are `KnownFeeds`, the registry (`feeds.go:24`, behind `feedMu`), `defaultSchedule`, and two default Prometheus counter vectors (`scheduler.go:20-28`).
- Tests built with `NewScheduler` share the default counter vectors but never read them; the tests that read counters build their own registry with `NewSchedulerWithRegistry`. Counter vectors are safe for concurrent use.
- Each DB-backed test has its own database from `testutil.NewTestDB`. Search each of the 18 DB-backed tests for `pg_locks`, `pg_stat` or role changes before adding the call; none was found at the plan's commit.
- `TestEPSSHandler_Success` is the first test of the binary today and pays the container start (4.28 s at baseline). After the change the first serial DB test pays it instead; the total does not change.

After completing Phase 2: review once from the perspective the tasks did not apply: does a parallel test log anything that a serial capturing test asserts on, or read the registry while a serial test changes it? (No, by the ordering rule above, but confirm that no capturing or registry test calls `t.Run` with `t.Parallel` subtests.) Stop when a round finds nothing material.

## Phase 3 — `internal/merge`

**Execution Status:** ✅ SHIPPED at `1aa1d316` on 2026-12-14

### Task 3.1 — One ingest helper (SD-32, in-package part)

Delete `ingestOrFatal` (`match_inputs_integration_test.go:54-59`) and replace its 11 calls (5 in `kev_fields_integration_test.go`, 6 in `match_inputs_integration_test.go`) with `mustIngest` (`range_data_integration_test.go:15-20`), which has the same parameters. Its failure message also names the CVE. Remove imports that become unused: plan review found the `merge` import of `match_inputs_integration_test.go` becomes unused if nothing else there uses it, and `context` stays.

### Task 3.2 — Pointer helpers (SD-35)

In `resolve_test.go`: delete `strPtr` (`:55-56`, no callers) and `boolPtr` (`:61-62`), and replace each `boolPtr(true)` / `boolPtr(false)` (14 calls) with `new(true)` / `new(false)`. Leave `f64Ptr` (see Scope).

No break test for Phase 3: no new helper or table. The targeted runs and the case set show the change.

## Phase 4 — Verification and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14 09:14Z (branch `claude/ingest-merge-test-cleanup`; steps 1-5 done)

1. After runs: `ingest-names-after.txt` is the before list with the four `TestBackoffDuration_*` names replaced by `TestBackoffDuration`. Alternate: after, before (from a temporary detached worktree at `40732f8b`, the commit this branch was cut from, so a moving `origin/dev` cannot change the comparison), after. Merge: `merge-names-u1.txt` once after. The ingest set names every top-level test (51 before, 48 after the backoff fold), so it is the whole package run by name; the orchestrator asked for before-and-after timing of performance fixes, which this is.
2. `test-targeted diff-cases` with a rename map, one tab-separated line per case with the fully qualified package on both sides (`github.com/scarson/cvert-ops/internal/ingest`): `TestBackoffDuration_NegativeInput` → `TestBackoffDuration/negative_input`, `_Zero` → `/zero`, `_One` → `/one`, `_Capped` → `/capped`. Expected: `REMOVED: 0`, `ADDED: 1` (the parent `TestBackoffDuration`), `STATUS_CHANGED: 0`, `STATUS: DIFFERENT` (exit 1, because of the new parent); ingest goes from 61 cases to 62. Merge: SAME.
2b. Rows of loops without `t.Run` in changed tests (CAMPAIGN.md section 10, item 1): state them before and after in the PR body. In this change: the KEV records loop in `TestIngest_KEVFieldsFromGoldenCatalog` (`kev_fields_integration_test.go:70-80`, rows `CVE-2021-44228` and `CVE-2023-23752`) and the `in_cisa_kev` loop in `TestResolveKEVFieldsClearedWhenNotInKEV` (`resolve_test.go:497-507`, rows `nil` and `false`). Task 3.1 and Task 3.2 edit a call inside each loop but not its rows; the PR body lists the rows before and after.
3. `--race --count 3` once for the ingest set and the merge set.
4. Break tests of Tasks 2.1 and 2.2, quoted in the PR body.
5. `golangci-lint run --allow-parallel-runners ./internal/ingest/... ./internal/merge/...` clean.
6. Implementation-log entry; Astra review of the diff (at most three rounds).
7. PR to `dev`, title `test(ingest,merge): ingest tests in parallel with the shared log capture; one merge ingest helper`. Body: before and after, case diff, break tests, race, lint, review, and the CI shards (every changed test is in `Test: Other`). Wait for CI with `gh pr checks <n> --watch` in the background; send the orchestrator the ready line with the CI result.
