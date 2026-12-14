# Test audit fix units: memlimit import, worker sleeps, check property tests, small packages

**Goal:** Four PR-sized units of the 2026-12-14 test-suite audit, one PR each, in this order: U-cmd-memlimit (AN-41), U-worker (AN-30, AN-31, AN-32), U-check (AN-14, AN-15, AN-16), U-small (AN-40, AN-51, AN-53, AN-54). Findings are in `dev/test-suite-audits/2026-12-14/inventory-cmd-cvert-ops.md`, `inventory-internal-worker.md`, `inventory-internal-check.md` and `inventory-alert-notify-small.md`. One plan and one review cover all four, as the orchestrator allows for small units.

**Architecture:** Test-only changes except U-cmd-memlimit, which moves one blank import between two files of `cmd/cvert-ops` (approved by Sam; `DECISIONS.md`, "Production changes: Astra's answer and what was decided"). No `internal/testutil` change; no file on the fan-out-per-event work's claimed list (`CAMPAIGN.md` section 3).

**Tech Stack:** Go 1.27, `testing/synctest`, `testutil.NewTestDB`, `testutil.WaitForLockWait`, the campaign runner `test-targeted`.

**Executor:** this session, unit by unit, one PR to `dev` per unit, each branch cut from current `origin/dev`. Subagents are not available (`CAMPAIGN.md` section 11); review is by the session's Codex collaborator (Astra).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by Astra (`codex-collab` session `cvert-testaudit-alert-notify`, turn 5, finished normally) in place of `plan-review-cycle`, whose Claude reviewers the campaign forbids; all findings applied
**Overall:** All four phases shipped and merged (as of 2026-12-14 09:30 UTC).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — U-cmd-memlimit | ✅ Shipped | `083ee03e` | [PR #350](https://github.com/scarson/CVErt-Ops/pull/350) merged at `16a78dca` |
| 2 — U-worker | ✅ Shipped | `b69d2b07`, `d502bcc1` | [PR #359](https://github.com/scarson/CVErt-Ops/pull/359) merged at `c9bdcb69` |
| 3 — U-check | ✅ Shipped | `0e4612a8`, `0fc33967`, `6fcc8853` | [PR #362](https://github.com/scarson/CVErt-Ops/pull/362) merged at `9d7be2b1` |
| 4 — U-small | ✅ Shipped | `be190496`, `3ad55edf`, `f90109b3`, `3bb20cd8` | [PR #379](https://github.com/scarson/CVErt-Ops/pull/379) merged at `6efecd6b` |

### Deviations
- Phase 1: no separate PR review round; Astra approved the exact edit in the plan review (turn 5), recorded in PR #350.
- Phase 2: `TestRunStaleRecovery_ErrorContinues` asserts its log as JSON records (Astra turn 6), not by substring count.
- Phase 3: subtest names are row indices, not row inputs; the aggregate checks run only when every subtest ran (Astra turn 7, `6fcc8853`).
- Phase 4: before-runs were not taken before the retention and audit edits; the orchestrator's baseline logs (`baseline/internal-retention.jsonl`, `baseline/internal-audit.jsonl`) are the before evidence.

### Discoveries
- `internal/check` with `-race`: package 83.35 s before, 37.74 s after on 24 logical CPUs (PR #362); the CI gain on 4 vCPUs is expected to be smaller.

## Constraints that hold for every phase

- **Runs** only through `/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg <pkg> --run <names> --label <unit>-<what> --log-dir 'C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify'`, named tests only, one line in the Bash tool. `--count 3 --race` only on tests whose parallelism or synchronisation changed.
- **Evidence per PR** (`CAMPAIGN.md` sections 7 and 10): before and after runs of the changed tests, `test-targeted diff-cases` with a rename map where names change, break tests with quoted red lines restored by `git checkout -- <file>`, `golangci-lint run --allow-parallel-runners <packages>`, an implementation-log entry.
- **Assertions:** none removed or weakened. If a synchronised assertion races, the fix is deterministic synchronisation, not a weaker assertion; if that cannot make it reliable, stop and report.
- **TDD in a test-only unit:** the red step is the break test against the changed test.
- **Pitfalls:** `dev/testing-pitfalls.md` section 14 (goroutine shutdown paths), 16 (log capture in parallel tests; database clocks).
- BEFORE each phase: invoke `superpowers:test-driven-development`; read the pitfalls sections above. BEFORE marking a phase complete: review the changed tests against `dev/testing-pitfalls.md`; run them and confirm green.

## Phase 1 — U-cmd-memlimit (AN-41)

**Execution Status:** ✅ SHIPPED at `083ee03e` on 2026-12-14 (PR #350 merged at `16a78dca`)

Branch `claude/test-audit-cmd-memlimit` from `origin/dev`.

### Task 1.1: move the import

- Remove from `cmd/cvert-ops/main.go:26-29` the comment and the blank import `_ "github.com/KimMachineGun/automemlimit"`.
- New file `cmd/cvert-ops/memlimit_linux.go`, package `main`, two ABOUTME lines, then the same comment and blank import, with one added comment sentence saying why it is Linux only: the memory limit it reads comes from Linux cgroups. No historical wording. The `_linux.go` file name is the build constraint; no `//go:build` line.
- `CLAUDE.md` "Binary init" (`import _ "github.com/KimMachineGun/automemlimit"` — auto-sets GOMEMLIMIT from cgroup limit) stays true: the import is still in the binary that runs in containers. No edit (and the file is on the claimed list).

### Task 1.2: evidence

1. `GOOS=linux go list -f '{{.Imports}}' ./cmd/cvert-ops` and the same for `windows` and `darwin`, each checked for exit status 0 on its own, then searched for `automemlimit`: present for linux, absent for the other two.
2. `GOOS=linux go build -o <scratchpad>/cvert-ops-linux ./cmd/cvert-ops` and `go build -o <scratchpad>/cvert-ops.exe ./cmd/cvert-ops` succeed (needs `web/dist`); outputs go to the session scratchpad, never the worktree.
3. Before log (already taken on `origin/dev`): `runs/alert-notify/20261214T073831Z-cmd-memlimit-before.jsonl`, `TestServeCmd_HasSkipAutoMigrateFlag`, one `GOMEMLIMIT` line. After: the same test with `--label cmd-memlimit-after`; `grep -c GOMEMLIMIT <log>` is 0.
4. Break: none applies (no test asserts the import); the evidence above is the check. Say so in the PR.

## Phase 2 — U-worker (AN-30, AN-31, AN-32)

**Execution Status:** ✅ SHIPPED at `b69d2b07` and `d502bcc1` on 2026-12-14 (PR #359 merged at `c9bdcb69`)

Branch from `origin/dev`. File: `internal/worker/pool_test.go` only. `testing/synctest` is already imported there and used by the periodic tests.

Facts: `pollInterval` = 2 s (`internal/worker/pool.go:30`), `staleCheckInterval` = 1 min (`:33`), both constants read by `runQueue` and `runStaleRecovery` through `time.NewTicker`. Inside a `synctest.Test` bubble those tickers run on the bubble's virtual clock, which advances only when every goroutine in the bubble is durably blocked; `synctest.Wait()` returns when they all are. The fake store's methods take a `sync.Mutex`, which is not a durable block for `synctest`, but they never block while holding it. `t.Parallel()` stays outside the bubble.

**No unbounded waits (Astra).** A live ticker always supplies another virtual-time event, so a regression that stops handler starts or ignores cancellation would not deadlock the bubble: it would advance virtual time forever. Every wait is therefore bounded: advance a known virtual duration with `time.Sleep` and `synctest.Wait()`, then inspect counters; after cancelling, `synctest.Wait()` and a non-blocking check that `done` is closed (`select { case <-done: default: t.Fatal(...) }`). Release blocked handlers and cancel on failure paths too (`t.Cleanup` or `defer` inside the bubble), so a failed assertion cannot leave the bubble waiting.

### Task 2.1: `TestRunStaleRecovery_CallsRecoverAndStops` (`pool_test.go:453`)

Desired: inside `synctest.Test`, start `p.runStaleRecovery(ctx)` in a goroutine; `time.Sleep(staleCheckInterval + time.Second)` (virtual); `synctest.Wait()`; assert `recoverCalls == 1` (an `atomic.Int32`); sleep one more interval; assert 2; cancel; `synctest.Wait()`; non-blocking check that `done` is closed (the "stops on cancel" assertion). Assert also that the `staleAfter` argument passed is `staleThreshold`.

### Task 2.2: `TestRunStaleRecovery_ErrorContinues` (`pool_test.go:485`)

Desired: same shape; `RecoverStaleJobs` returns an error; after two virtual intervals assert `calls == 2` (the loop continued after the first error). The rewrite reaches the error path, which logs through `slog.Error` to the default logger, so this one test becomes serial and calls `testutil.CaptureDefaultLog(t, testutil.TextLog, nil)` before entering the bubble, then asserts exactly two "stale job recovery error" records naming the error (Astra; no production logger change, AN-33 stays with Sam).

### Task 2.3: `TestRunQueue_ConcurrentProcessing` (`pool_test.go:581`)

Desired: inside `synctest.Test`. Advance virtual time by `maxConc*pollInterval + time.Second` and `synctest.Wait()`; assert three starts (`len(started) == 3`) and `running == maxConc` (the existing assertion). Advance `2*pollInterval` more and `synctest.Wait()`; assert `maxRunning == maxConc` and no fourth start. Release, cancel, `synctest.Wait()`, non-blocking check of `done`.

### Task 2.4: `TestRunQueue_ConcurrencyOneIsSequential` (`pool_test.go:650`)

Current weakness: with a 2 s poll and a 50 ms handler, handlers would never overlap even without the semaphore. Desired, inside `synctest.Test`: handlers block on a channel. Advance one tick and `synctest.Wait()`: exactly one start. Advance two more ticks and `synctest.Wait()`: still one start, `maxRunning == 1`. Release the first handler, `synctest.Wait()` (its semaphore slot is freed), advance one tick, `synctest.Wait()`: exactly two starts. Keep the test name and the `maxRunning <= 1` assertion. Replace the unsynchronised `jobCount++` with an atomic counter.

### Task 2.5: the five 50 ms startup sleeps (AN-32)

`TestStartWithImmediateCancel` (`:197`), `TestStartMultipleQueuesShutdown` (`:249`), `TestRunQueue_ContextCancellationStops` (`:520`): inside `synctest.Test`, replace `time.Sleep(50 * time.Millisecond)` with `synctest.Wait()` (all goroutines blocked on their tickers), then cancel, `synctest.Wait()`, and a non-blocking check that `done` is closed, which replaces the `time.After(5 * time.Second)` guard with a bounded check. (Tasks 2.1 and 2.2 cover the other two sleeps.)

### Task 2.6: evidence

- Before and after runs of the 7 changed tests (Tasks 2.1-2.5); `--count 3 --race` after. Case set unchanged (no renames).
- Breaks, one run each: (a) `runStaleRecovery` never calls `RecoverStaleJobs` (replace the call with `n, err := 0, error(nil)` so the declarations stay valid, `pool.go:311`): Tasks 2.1 and 2.2 red; (b) `runStaleRecovery` returns after the first error (`continue` changed to `return`): Task 2.2 red; (c) the semaphore in `runQueue` is bypassed (`sem` capacity made `1 << 20`): Tasks 2.3 and 2.4 red. Each restored with `git checkout -- internal/worker/pool.go`.

## Phase 3 — U-check (AN-14, AN-15, AN-16)

**Execution Status:** ✅ SHIPPED at `0e4612a8`, `0fc33967` and `6fcc8853` on 2026-12-14 (PR #362 merged at `9d7be2b1`)

Branch from `origin/dev`. Files: `internal/check/cpe_below_test.go`, `cpe_test.go`, `fix_test.go`, `input_test.go`, `keys_test.go`, `names_test.go`.

### Task 3.1: `TestCNAOrdersNeverPlaceADottedNumberBelowNumericOrder` (`cpe_below_test.go:521`)

Desired: build `dotted` as now (592 versions). Split the outer loop into 8 parallel subtests over `slices.Chunk(dotted, 74)`, named `rows_<first index>-<last index>`. Each subtest runs the unchanged inner body for its rows against every version: one `NumericOrder` call per pair, six order calls, the same `t.Errorf`. Each subtest writes into its own result slot (a slice indexed by chunk, no mutex): the count of reference `NumericOrder` comparisons it made, and the count of successful comparisons per order. After the group, the parent sums the slots and keeps the "compared no pair" check per order, plus a new check that the reference comparisons total 592 × 592 = 350,464 (counted at the explicit reference call only; `custom` and `""` call `NumericOrder` internally too, which is not counted). The parent waits for the parallel subtests by wrapping them in a non-parallel `t.Run("rows", ...)` group, which returns only when its parallel children finish. `custom` and `""` keep separate counts.

### Task 3.2: `TestEvaluateLeavingOutRowsBelowChangesNoAnswer` (`cpe_below_test.go:449`)

Desired: one parallel subtest per request (`equivalenceRequests()`, 19 requests: 14 dotted singletons and 5 more), named by index, inside a non-parallel group; each subtest computes its own `leftOut`, `fixes`, `tooMany`, `floors` and `Counts` into its own result slot; the parent sums the slots after the group and checks the same thresholds. The generated corpus (`equivalenceCVEs()`) is built once and treated as read-only. `rowsFor`, `parseItems`, `runWith` and `evaluateItems` must be safe to call from several goroutines: confirm by reading them before the change (no package-level mutable state), and by the `--race` run.

### Task 3.3: `t.Run` per row (AN-16)

`TestCPEProductKey` (`cpe_test.go:441`), `TestFixMajor` (`fix_test.go:339`), `TestSplitCPE` (`input_test.go:322`), `TestParseProductValueAccepts` (`input_test.go:351`), `TestParseProductValueRefuses` (`input_test.go:387`), `TestNextPrefix` (`keys_test.go:263`), `TestIsOtherProduct` (`names_test.go:327`). Subtest names from the row's input, made unique; the error messages stay. A `continue` inside a loop body that becomes a subtest closure becomes `return` (`input_test.go:375`). `TestEvaluateItemOverLimitGroupsNoRows` stays serial (`testing.AllocsPerRun`).

### Task 3.4: evidence

- Before and after runs of the 9 changed tests, and once each with `--race` before and after (the orchestrator's request: `internal/check` takes 114.6 s in CI with `-race`, finding INFRA-21 in `inventory-ci.md`). Report both pairs.
- Case diff: the new subtests, listed; no case removed. Rows before and after per changed test (counts) in the PR body.
- Breaks: (a) `version.NumericOrder` reverses one known comparison (`1.0.0` against `2.0.0`), so the log stays short: Task 3.1 red; (b) the parent skips slot 0 when summing: Task 3.1's 350,464 check red, which proves the sum is checked; (c) for Task 3.2, `CPERowBelow` (`internal/check/cpe.go:37-39`) treats an exact version equal to the floor as below it, which removes matching evidence: red. Restored each time.

## Phase 4 — U-small (AN-40, AN-51, AN-53, AN-54)

**Execution Status:** ✅ SHIPPED at `be190496`, `3ad55edf`, `f90109b3` and `3bb20cd8` on 2026-12-14 (PR #379 merged at `6efecd6b`)

Branch from `origin/dev`. Files: `cmd/cvert-ops/auto_migrate_test.go`, `internal/retention/runner_test.go`, `internal/retention/runner_bugfix_test.go`, `internal/audit/writer_test.go`, `internal/secure/ratelimit_test.go`, `internal/ai/quota_test.go`.

### Task 4.1: `TestAutoMigrate_InvalidURL_ReturnsError` (AN-40)

`postgres://invalid:5432/...` (host-name resolution, 5.6 s) becomes a closed local port: open a listener on `127.0.0.1:0`, take its port, close it, and use `postgres://cvert:cvert@127.0.0.1:<port>/nonexistent?connect_timeout=1`. Assert, as now, an error; also assert it mentions `ping` (`main.go:677-679` wraps the ping error), so the test cannot pass on a different failure.

### Task 4.2: retention and audit loggers (AN-51)

- Retention: every `retention.NewRunner(db.Store, cfg, slog.Default())` (13 sites) gets a per-test logger writing JSON to a buffer (`slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))`, a small helper in `runner_test.go`). Tests that mean to produce warnings or errors assert them by message and `table` attribute: `TestRunner_MaxRuntime` (`runner_test.go:242-265`, the true source of the warnings the baseline attributed to `TestRunner_AllTables`) asserts "retention max runtime reached, stopping" and the set of tables, without pinning `deleted_so_far`; the broken-table test (`runner_test.go:684`) asserts one error naming `cve_raw_payloads`; the cancelled-context test (`runner_bugfix_test.go:14-29`) asserts its "retention context cancelled" warnings, one per table. Other tests assert they logged no record at WARN or above. The minimum-window test's existing logger stays (`runner_test.go:787-795`). Parallelism is unchanged.
- Audit `TestWriter_NonBlocking` (`writer_test.go:257`): pass a per-test logger to `audit.NewWriter`. Prove non-blocking: in a separate transaction, `LOCK TABLE audit_log IN ACCESS EXCLUSIVE MODE`; call `w.Log(...)` from a goroutine that closes a channel when it returns, and `select` on that channel with a 10 s timeout, failing if `Log` has not returned; `tdb.WaitForLockWait(t, ctx, "audit_log", nil)` shows the insert is waiting; then, in the locking transaction, `DROP TABLE audit_log CASCADE` and commit, so the waiting insert fails (PostgreSQL rechecks the relation after acquiring the lock); `w.Flush()`; assert one ERROR record "audit log insert" with `entity_type=test`, and no other record. A `defer` rolls the locking transaction back on every failure path before anything waits on the writer, so a failure cannot hang cleanup. The test stays parallel.

### Task 4.3: `TestEventRateLimiter_TTLEviction` (AN-53)

Inside `synctest.Test`: build the limiter in the bubble (its eviction ticker then runs on virtual time), add the 1,000 keys and assert 1,000 buckets exist (so the zero below is not vacuous), advance the injected clock past the TTL, `time.Sleep(ttl)` (virtual), `synctest.Wait()`, and assert `remaining == 0`. `evict` removes every expired bucket (`ratelimit.go:87-115`, checked by Astra), so zero is correct and stronger than `remaining > 100`. `defer rl.Stop()` stays.

### Task 4.4: `TestResolveLimit_TierDefault` (AN-54)

`t.Run(fmt.Sprintf("tier=%q", tt.tier), ...)` per row, parallel.

### Task 4.5: evidence

- Before and after runs per package of the changed tests; case diff; `--count 3 --race` for the audit and secure tests.
- Breaks: (a) `autoMigrate` returns nil when the ping fails: Task 4.1 red; (b) `audit.Writer.Log` runs the insert synchronously (call the goroutine body directly): the non-blocking assertion red (bounded by the test, not a hang: the test must detect a blocked `Log` within a few seconds and fail, through a goroutine and `select` with a timeout of 10 s); (c) retention logs at Warn instead of Error for a failed table: the broken-table assertion red; (d) `evict` skips every second key: Task 4.3 red.

After all four phases: review the batch once from a perspective the tasks did not apply (for example, a `synctest` bubble that silently passes because a goroutine escaped it). Run further rounds only while the previous one produced material findings.
