# Test audit: secure writer logs and DSL test tables

**Goal:** two small fix units of the 2026-12-14 test-suite audit, in the alert-notify area.
- U-secure-logs (findings AN-50, AN-52): the 1,045 unasserted log lines from `internal/secure`'s writer tests become assertions.
- U-dsl-tables (AN-10 to AN-13): the copy-paste test functions in `internal/alert/dsl` become named table rows, every loop over rows gets `t.Run`, and the generic post-filter cases in `internal/alert` move to the dsl package.

**Architecture:** no production change in either unit (the orchestrator decided "no production change" for `secure.EventWriter`'s logger, DECISIONS.md row 5).
- U-secure-logs captures the process-wide default logger with `testutil.CaptureDefaultLog` in the writer tests, which are serial already.
- U-dsl-tables changes only test structure. Every assertion an old function made, a row makes, and every old top-level name survives as a subtest name.

**Tech Stack:** Go 1.27, `testutil.CaptureDefaultLog` / `CapturedLog.JSONRecords`, testcontainers Postgres (`internal/secure` writer tests only).

**Sources.**
- Findings: the campaign's `dev/test-suite-audits/2026-12-14/inventory-alert-notify-small.md` (AN-13, AN-50, AN-52, sections 4 and 6) and `inventory-internal-alert-dsl.md` (AN-10, AN-11, AN-12, section 5), in the orchestrator's worktree.
- Unit scope: the handoff `docs/handoffs/2026-12-14-test-audit-alert-notify-fix-units-handoff.md` ("U-secure-logs", "U-dsl-tables").

Two PRs, one per phase; Phase 2 starts after Phase 1's PR is open.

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 3 rounds, terminating round independent (Codex collaborator, cross-model, turn 14 of the alert-notify review session); its one remaining correction (keep the rollback-error assertion) applied as it specified, with no further round needed by its verdict
**Overall:** Phase 1 shipped and merged; Phase 2 in review in PR #390 (as of 2026-12-14 09:30 UTC).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — U-secure-logs | ✅ Shipped | `98177be8`, `82e86f45` | [PR #384](https://github.com/scarson/CVErt-Ops/pull/384) merged at `2292dcdd` |
| 2 — U-dsl-tables | 🚧 In review | `f3c07bdf`, `95a61394`, `773abf7b` | [PR #390](https://github.com/scarson/CVErt-Ops/pull/390) open |

### Deviations
- _None yet._

### Discoveries
- _None yet._

## Rules for every task

- Campaign rules:
  - run tests only through `test-targeted` with named tests;
  - change only these files;
  - never delete or weaken a test;
  - commit before break tests and restore each break with `git checkout -- <file>`.
- BEFORE starting work: invoke `/superpowers:test-driven-development` and read `dev/testing-pitfalls.md`. BEFORE marking a task complete: review the tests against that file and run them green.
- If an assertion races or flakes, fix the synchronization; never remove or weaken the assertion. If that fails, stop and report.
- Commit subjects say what happened to assertions ("add", "strengthen", "preserve").

## Phase 1 — U-secure-logs (AN-50, AN-52)

**Execution Status:** ✅ SHIPPED at `98177be8` and `82e86f45` on 2026-12-14 (PR #384 merged at `2292dcdd`)

Branch from `origin/dev`: `claude/test-audit-secure-logs`. Files: `internal/secure/writer_test.go`, `internal/secure/syslog_test.go`. `EventWriter` logs through the `slog` package functions (`internal/secure/writer.go:74,87,103,117,129,153,158`):
- WARN "security event rate limited" (`event_type`, `actor_ip`);
- WARN "security event writer at capacity, dropping event" (`event_type`);
- ERROR "security event writer panic", "security event write failed", "security event syslog send failed", "syslog close failed";
- WARN "security event writer: timed out waiting for pending writes".

### Task 1.1 — A strict log check for the writer tests

In `writer_test.go`, add a helper `captureWriterLog(t, expected ...string) *testutil.CapturedLog`:
- It calls `testutil.CaptureDefaultLog(t, testutil.JSONLog, &slog.HandlerOptions{Level: slog.LevelDebug})`. That call refuses a parallel test, which keeps these tests serial.
- It registers a `t.Cleanup` that fails the test on any WARN or ERROR record whose `msg` is not in `expected`. This mirrors `newTestRunner` in `internal/retention/runner_log_test.go`.
- Register it before `NewEventWriter`, so the cleanup runs after the writer's deferred `Stop` (cleanups run last-registered first, and `defer` runs before any cleanup).

Each test calls `w.Stop()` explicitly before reading the log, so no write goroutine is still logging. `TestSecurityEventWriter_SetSyslogRaceSafe` gets an explicit `ew.Stop()` after its `wg.Wait()`.

The sums below hold only if every accepted write finished. So none of these tests lists as expected:
- the ERROR records "security event write failed" and "security event writer panic";
- the WARN "security event writer: timed out waiting for pending writes", which `Stop` logs when it returns with writes outstanding.

A `t.Cleanup` runs after the test body, too late to stop the counts being read. So the strict check is a callable helper, `checkWriterLog(t, logs, expected...)`. Each test calls it right after its explicit `Stop` and before any count query, so a failed write, a panic or a drain timeout is reported before any count is read. `captureWriterLog` also registers it as a cleanup, as a fallback for records written after that call.

Assertions:

| Test | Expected records |
|---|---|
| `TestSecurityEventWriter_WritesEvent` | none at WARN or above |
| `TestSecurityEventWriter_DifferentKeysNotLimited` | none |
| `TestSecurityEventWriter_RateLimitsWrites` | exactly 5 WARN "security event rate limited", each with `event_type` = `secure.EventAuthLoginFailed` and `actor_ip` = `10.0.0.1`; together with the existing 10 stored rows that accounts for all 15 writes |
| `TestSecurityEventWriter_SetSyslogRaceSafe` | only WARN "security event rate limited" (`actor_ip` `10.0.0.99`) and WARN "...at capacity...". The new assertion: rate-limited records + at-capacity records + stored `security_events` rows == 1,000 (20 goroutines × 50). Also assert at least 1 stored row. **Do not assert exactly 990**: the limiter's one-minute window can roll over during a slow run |
| `TestEventWriter_BoundedConcurrency` | only WARN "...at capacity, dropping event". Assert at-capacity records + stored rows == 100 (unique IPs, so nothing is rate-limited), at least one record of each. The existing `<= 50` and `> 0` checks and the goroutine check stay. The test stays serial: it reads `runtime.NumGoroutine()` |

Use `JSONRecords(t, "msg", <message>)` to count records and check their attributes and levels (each record's `level` must be the expected one).

**`TestEventWriter_BoundedConcurrency`'s locking connection** (`writer_test.go:155-167,196-201` at `888a6e47`) has no deferred release today: a failed setup or rollback strands it and blocks the pool's cleanup. pgx forbids using a connection after `Release` (`pgxpool/conn.go`), so a second, unconditional `ROLLBACK` is not allowed. Instead:
- Right after `Acquire`, define one idempotent helper that keeps today's rollback assertion (`writer_test.go:196-199` fails the test if `ROLLBACK` fails). Inside a `sync.Once`, it records the `ROLLBACK` error and then calls `Release` unconditionally; it returns the recorded error on every call. `defer unlock()` ignores the result. The explicit call on the success path fails the test (`t.Fatalf("rollback lock: %v", err)`) when it is non-nil.
- After `NewEventWriter`, add `defer func() { unlock(); w.Stop() }()`. On a failure path, the lock is released before `Stop` waits for the blocked writes, so `Stop` does not run into its timeout.
- The success path calls `unlock()` explicitly where the test rolls back today (`writer_test.go:196-201`), then `w.Stop()`, then `checkWriterLog`, then the counts.

`Stop` is safe to call twice: its rate limiter uses a `sync.Once`. A second `wg.Wait` returns at once only if the first `Stop` drained; after a drain timeout it can wait up to 10 s more (`writer.go:141-154`). So `checkWriterLog` fails the test with `t.Fatalf` on any unexpected record, and the counts are never read after a failed drain.

### Task 1.2 — Parallel syslog tests (AN-52)

`syslog_test.go` does not use `EventWriter` or the default logger (`internal/secure/syslog.go` has no `slog` call; confirm with grep before the change). Add `t.Parallel()` to its eight tests. Three create their own listener on `127.0.0.1:0` (`syslog_test.go:42,107,157`); the other five need none. If any test shares state or a fixed port, leave it serial and record why in Deviations.

### Task 1.3 — Evidence

- Before and after runs of the 13 tests through `test-targeted` (before on `origin/dev`); `diff-cases` SAME; `--race --count 3` once.
- The run's test output holds no unasserted writer log lines (count "security event" in the runner's log before and after).
- Breaks, each must turn a named test red:
  - (a) the rate-limit `slog.Warn` removed: `RateLimitsWrites` and `SetSyslogRaceSafe` red;
  - (b) the at-capacity warning logged at Error: `BoundedConcurrency` red (level check);
  - (c) `Write` drops at capacity without logging: the sum check in `BoundedConcurrency` red.
- golangci-lint on `./internal/secure/...`; implementation-log entry; Astra PR review; CI green before the ready line.

## Phase 2 — U-dsl-tables (AN-10, AN-11, AN-12, AN-13)

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T09:13Z (branch `claude/test-audit-dsl-tables`; PR #390 open)

Branch from `origin/dev` after Phase 1's PR is open: `claude/test-audit-dsl-tables`. Files: `internal/alert/dsl/dsl_test.go`, the dsl test files named in Task 2.3, `internal/alert/dsl/postfilter_test.go`, `internal/alert/postfilter_test.go`. Not `where_golden_test.go` or `testdata/where.golden`: **no golden rewrite**.

**Before any edit:** run the whole set of affected tests on `origin/dev` through `test-targeted` and keep the log; it is the "before" side of every `diff-cases` and the rename map.

### Task 2.1 — `TestValidate` table (AN-10)

Which functions qualify, 37 rows:
- the 36 that the inventory's command finds (`inventory-internal-alert-dsl.md` section 5: a body of at most 11 lines that calls `dsl.Validate(r, false)` and checks `hasError(errs)`), less `TestValidate_ShortContainsWarning`: 35;
- plus the two single-rule checks for no errors at all, `TestValidate_ValidRule` (`dsl_test.go:367-374` at `888a6e47`) and the one at `dsl_test.go:2894-2902`.

The six-value loop at `dsl_test.go:1886-1894` stays standalone. List the 37 in the PR body before editing. Functions that do anything else stay as they are.

- One `TestValidate(t *testing.T)` with rows `{name, rule, want}`. `name` is the old function name without `TestValidate_` (for example `UnknownField`); `t.Run(name, ...)` with `t.Parallel()`.
- `want` keeps each old function's exact check, one of three kinds, never a weaker one:
  - **no errors or warnings:** `len(errs) == 0`, for functions that checked that;
  - **no blocking error:** `!hasError(errs)`, which permits warnings, for functions that checked that;
  - **an error:** `wantField` and `wantMessage` (substring). The test asserts that some returned error with `Severity == "error"` has exactly that `Field` (which may be empty: the regex-only rule error has none, `validator.go:165-170`) and a `Message` containing that substring. This fixes finding section 4: 20 of these tests cannot tell one error from another today.
- `TestValidate_ShortContainsWarning` (`dsl_test.go:484-493`) requires a warning and no error, so it stays a standalone function.
- Read each expected field and message from the code that produces it (`internal/alert/dsl` validation), not from a run. Then run red first, by putting a wrong substring in one row, to see the check bite.

### Task 2.2 — `TestCompile` table (AN-11)

Which functions qualify: the 43 found by the inventory's second command (compile, `sqlOf`, substring checks, at most 13 lines). List them in the PR body.
- One `TestCompile` with rows `{name, rule, watchlists []uuid.UUID, sqlContains []string, sqlNotContains []string, check func(t *testing.T, c *dsl.CompiledRule, sql string, args []any)}`:
  - `watchlists` is passed to `compileRule` (some functions compile with watchlist IDs, `dsl_test.go:781-789,1978-1989` at `888a6e47`);
  - `sqlNotContains` holds forbidden fragments (`:744-754,791-798,1094-1104,1219-1229`);
  - `check` is nil or holds, verbatim, every assertion that is not a plain substring test: argument checks (`assertOneArrayArg`), case-insensitive comparisons (`:696-706`), post-filter cardinality (`:768-779`).
- Every check of the old function appears in its row; nothing is added that the old function did not check, and nothing is dropped. A function whose assertions cannot be expressed this way stays standalone; list those in the PR body.
- **Do not** move rows into `whereGoldenRules`: that would rewrite the golden file.

### Task 2.3 — `t.Run` per row (AN-12)

The 15 loops listed in `inventory-internal-alert-dsl.md` section 5:
- `cve_id_test.go:12`
- `dsl_test.go:2348,2445,2483,2593,2679,2746,2785,2854`
- `kev_fields_test.go:59,90,121`
- `operator_value_refusal_test.go:58`
- `regex_rules_test.go:116`
- `sets_test.go:459`

Line numbers are at the inventory's commit; find each by its loop. Wrap each row in `t.Run` with a name made from the row's own fields (its name field if it has one, otherwise the input value, formatted with `%q`). Add `t.Parallel()` in the subtest only where the parent is parallel and the row shares no state. A `continue` that skips to the next outer row becomes `return` in the subtest. A `continue` in an inner loop stays (`dsl_test.go:2396,2772`, `kev_fields_test.go:141`). Record each loop's row count before and after in the PR body. `sets_test.go:506-515` (the 5,000-ID parameter test) is not one of these and stays unchanged.

### Task 2.4 — Post-filter cases move to the dsl package (AN-13)

`internal/alert/postfilter_test.go` has 9 tests of `dsl.ApplyPostFilters` with `cveSummary` targets.
- Keep in `internal/alert` the test that covers `cveSummary.PostFilterField` (`internal/alert/evaluator.go:51-55`): the `RegexMatch` case. It must explicitly cover both fields the method dispatches, `cve_id` and the description. Its description assertion stays in the test function itself (`internal/alert/postfilter_test.go:23-41`), not in a subtest. A `cve_id` assertion is added beside it in the same function, because none of the nine cases selects `cve_id` today. That adds coverage and no new test case.
- Moved cases keep their exact ID assertions (`postfilter_test.go:140-145,164-169`).
- Move each other case into a table in `internal/alert/dsl/postfilter_test.go` with the dsl `testTarget` type, keeping the old name as the row name.
- A case whose inputs and assertions equal an existing dsl test exactly may be dropped only if Sam approves. The inventory found none provably identical, so plan for none and list every moved case in the PR body.

### Task 2.5 — Evidence

- A rename map file for `test-targeted diff-cases --rename-map`, in the TSV form it requires, with package-qualified keys. Each old top-level name maps to its new subtest name, for example `github.com/scarson/cvert-ops/internal/alert/dsl TestValidate_UnknownField` to `... TestValidate/UnknownField`; moved post-filter cases map across packages. Every destination is unique.
- `diff-cases` with the map, over the combined logs of both packages (`internal/alert/dsl` and `internal/alert`'s post-filter tests): 0 removed, 0 status changes, and no rename-map entry left unmatched. The added cases are the new table parents (`TestValidate`, `TestCompile`, the dsl post-filter table) and the Task 2.3 subtests, and nothing else.
- Search for the old test names (`git grep` in this repository) and update every living reference found here, as `CAMPAIGN.md` requires. List references in the campaign's own documents, which this session does not edit, for the orchestrator.
- `--race --count 3` once on the dsl package's changed tests; golangci-lint on `./internal/alert/...`; implementation-log entry; Astra PR review; CI green.
- Breaks, each must turn a named row red:
  - (a) change one validation message in the dsl source: its `TestValidate` row red on the message check;
  - (b) change the `gte` operator's SQL from `>=` to `>` (`compiler.go:321-322` at `888a6e47`): the `FloatGTE` row red;
  - (c) make `ApplyPostFilters` ignore `Negate`: the moved negate rows red.
- Line count before and after (`wc -l` of the changed files) in the PR body.

**After each phase:** review the batch once from the perspective of a reviewer who reads only the old functions and the new rows side by side: does any row assert less than its old function? Run further rounds only while the previous one produced material findings.
