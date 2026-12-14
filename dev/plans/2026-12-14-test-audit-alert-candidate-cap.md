# Test audit: candidate cap as an Evaluator field (internal/alert)

**Goal:** the four tests that cross the alert candidate cap seed 5,000 to 5,100 CVEs each (114 s of the 2026-12-14 baseline). Make the cap a private `Evaluator` field, set to 5,000 by `New`, with a test-only setter, so those tests cross a cap of 3 to 5 with a handful of CVEs written through the merge pipeline, and prove everything the 5,000-row versions prove.

**Architecture:** `candidateCap = 5000` (`internal/alert/evaluator.go:29`) stays as the production default. `Evaluator` gets `maxCandidates int`; `New` sets it and `chunkSize` from the constant. Every read of the cap on a query path reads the field, passed explicitly to the package-level builders and runner. A setter in `export_test.go` (compiled only into this package's tests) sets cap and chunk size together.

**Tech Stack:** Go 1.27, squirrel, testcontainers Postgres through `testutil.NewTestDB`, `merge.Ingest` for fixtures.

**Approval and conditions.** Sam approved the change on 2026-12-14 (about 07:17 UTC) under the condition that the Codex collaborator agreed; it agreed with conditions, all adopted as acceptance criteria. The authoritative list is in the campaign's `DECISIONS.md` (`dev/test-suite-audits/2026-12-14/DECISIONS.md` in the orchestrator's worktree, section "Astra's conditions for the cap change"). Each task below names the conditions it satisfies.

**Start condition.** No code before the fan-out-per-event PR (the work that holds `evaluator.go`, `evaluator_test.go` and other `internal/alert` test files) has merged to `dev`. Its third task adds a function in `evaluator.go` that calls the candidate query functions; that function must pass the field too (Task 2).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 4 rounds, terminating round independent (Codex collaborator, cross-model, turn 11 of the alert-notify review session)
**Overall:** Not started. Waits for the fan-out-per-event PR to merge to `dev`.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Cap field, setter and builder tests | ⬜ Not started | — | — |
| 2 — Small-cap versions of the four cap tests | ⬜ Not started | — | — |
| 3 — Breaks, evidence, review, PR | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- `UpdateAlertRuleRun`'s `int32` conversions of batch and EPSS run totals (`evaluator.go:293` at `7e83f95f`) rest on an unenforced assumption about run size; hardening is outside this unit (see Task 1.3, step 8).

## Rules for every task

- Campaign rules: run tests only through `test-targeted` with named tests; never run, edit or rename the `keptingest` tests (`internal/alert/kept_ingest_*_test.go`); never touch the Docker volume `cvert-check-ingest-pgdata`; never delete or weaken a test.
- BEFORE starting work: invoke `/superpowers:test-driven-development` and read `dev/testing-pitfalls.md` (section 7: no raw-SQL CVE seeding). BEFORE marking a task complete: review the tests against that file and run them green.
- If an assertion races or flakes, fix the synchronization; never remove or weaken the assertion. If that fails, stop and report.
- Do NOT change: `internal/alert/dsl/sets_test.go:506-515` (the 5,000-ID parameter test), the API schema text that states 5,000 (`internal/api/alert_rules.go:840,851`), the activation page size (`activationBatch = 1000`), the activation-path pagination tests, or `kept_ingest_measure_test.go`.
- A small cap never reaches a test that runs an activation scan: activation discards the partial flag, so a cap under the 1,000-row page would drop candidates without failing.

## Phase 1 — Cap field, setter and builder tests

**Execution Status:** ⬜ NOT STARTED

### Task 1.1 — Constructor and setter tests (red)

New file `internal/alert/candidate_cap_internal_test.go`, package `alert` (internal: it reads private fields, as `kept_ingest_measure_test.go` does).

- `TestNew_CandidateCapIsFiveThousand`: `New(nil, nil, nil, slog.New(slog.DiscardHandler), 0)`; assert `maxCandidates == 5000` and `chunkSize == 5000` against the literal, and `activationBatch <= maxCandidates` (the activation page fits under the cap). Condition: constructor test.
- `TestSetCandidateCap`: on a `New` evaluator, `SetCandidateCap(3)` sets `maxCandidates` and `chunkSize` to 3; `SetCandidateCap(0)` and `SetCandidateCap(-1)` panic (checked with `recover` in a subtest each) and leave the fields unchanged. Condition: setter rejects non-positive values, sets both together.

Red: the field and setter do not exist (compile failure counts as red for this task; record it).

### Task 1.2 — SQL limit test (red)

In the same file, `TestCandidateQuery_LimitIsOnePastCap`, with a rule compiled from `[{"field":"cvss_v3_score","operator":"gte","value":1.0}]` built with `dsl.ParseConditions` and `dsl.Compile` directly (the `compileRule` helper in `dryrun_lookback_test.go` belongs to the external package `alert_test` and is not visible here):

- `candidateQuery(compiled, nil)` (the default-cap form, see Task 1.3) ends in `LIMIT 5001`.
- `candidateStatement(compiled, nil, 3)` ends in `LIMIT 4`.
- The look-back statement built with cap 3 ends in `LIMIT 4` (call the builder `lookback.go` uses, with the field value).

Match the suffix with `strings.HasSuffix` on the trimmed SQL, or a `LIMIT (\d+)$` regexp; squirrel renders the limit as a literal. Condition: one test asserts the SQL limit, so a hard-coded `LIMIT 5001` fails it.

### Task 1.3 — The field and the builders (green)

`internal/alert/evaluator.go`:

1. Field `maxCandidates int // the candidate cap: more matching rows than this fail the query closed` on `Evaluator`; `New` sets `maxCandidates: candidateCap` beside `chunkSize: candidateCap`.
2. `candidateSelect(compiled, candidateIDs, columns, maxCandidates int, narrowing ...sq.Sqlizer)`: `Limit(uint64(maxCandidates + 1))`. Update the `//nolint:gosec // G115` reason: the value is positive because `New` sets the constant and the test setter rejects non-positive values. Update the doc comment ("a LIMIT one past maxCandidates").
3. Rename the production builder `candidateQuery` to `candidateStatement(compiled, candidateIDs, maxCandidates int)`; `queryCandidates` calls it with `e.maxCandidates`.
4. `runCandidateQuery[T](ctx, tx, log, source, maxCandidates int, query, args, scan)`: the overflow check is `len(candidates) > maxCandidates`, and the warning's `"cap"` attribute is `maxCandidates`. Update its doc comment.
5. `dryRunCorpus`: `CandidatesEvaluated: e.maxCandidates + 1`.
6. `lookback.go:85,91`: pass `e.maxCandidates` to `candidateSelect` and `runCandidateQuery`. Read the rest of `lookback.go` for any other use of the constant and move it to the field.
7. Any function the fan-out PR added that calls `candidateSelect`, `candidateStatement`/`candidateQuery` or `runCandidateQuery` passes `e.maxCandidates`.
8. After the edit, `grep -n candidateCap internal/alert/*.go` outside `_test.go` must show only the constant, `New`, and comments that are true. The `UpdateAlertRuleRun` G115 notes "bounded by candidateCap" (`evaluator.go:145,293` at `7e83f95f`) are false: a batch run's totals add up over every chunk, so they can exceed the cap. Change each reason to state the real bound honestly:
- realtime (`:145`) evaluates one candidate CVE, so its candidate count is at most 1 and its match count at most 1 (`evaluator.go:127,136,571-574,632` at `7e83f95f`);
- batch and EPSS (`:293`) add up over every chunk of the run's changed CVEs, so the conversion assumes a run changes fewer than about 2.1 billion CVEs, an operational assumption that nothing enforces.

This changes only the comments. Hardening the conversion is outside this unit; record it under Discoveries.

**Orchestrator's conditions on the test-only wrapper** (2026-12-14):
1. It lives in a `_test.go` file that the keptingest build also compiles (`export_test.go` has no build tag), and `go vet -tags keptingest ./internal/alert` is evidence; the keptingest tests are never run.
2. It passes the production default cap and nothing else. No production call site can reach the query functions without stating a cap, so the criterion "the effective cap is passed explicitly to `candidateQuery`, `candidateSelect` and `runCandidateQuery`" stays true for production code. Astra's answer to "does this wrapper weaken any criterion in DECISIONS.md" (turn 10 of the alert-notify review session, 2026-12-14): **No.** The test-only function delegates to the same production builder with the default cap; every production caller supplies its effective cap explicitly; the SQL-limit test covers both limits; and the tagged compilation check stays required.

`internal/alert/export_test.go` (add to the ABOUTME's list of what tests set):

- `SetCandidateCap(n int)`: panics with a message naming the value when `n <= 0`; otherwise sets `e.maxCandidates = n` and `e.chunkSize = n`. Doc comment: never use it in a test that runs an activation scan.
- `candidateQuery(compiled *dsl.CompiledRule, candidateIDs []string) (string, []any, error)`: returns `candidateStatement(compiled, candidateIDs, candidateCap)`. It keeps the `keptingest` measurement tests compiling unchanged (they call `candidateQuery(compiled, ids)` at seven sites and name `candidateCap` at two) and is the default-cap form Task 1.2 asserts, which keeps the `unused` linter satisfied in the default build. Doc comment says both.

Green: Tasks 1.1 and 1.2 pass. Then `go vet -tags keptingest ./internal/alert` compiles (it runs nothing). Condition: cap passed explicitly; keptingest still compiles; overflow warning reports the effective cap.

**After this group:** review the batch once from the perspective of a reader who only sees `evaluator.go`'s diff: is there any remaining read of the constant on a query path, and does any caller still build a statement with a different cap than it checks against?

## Phase 2 — Small-cap versions of the four cap tests

**Execution Status:** ⬜ NOT STARTED

Before editing, run the four tests through `test-targeted` for the before-timing and case set (`TestDryRun_CandidateCapFailClosed`, `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap`, `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap`, `TestDryRunLookback_CandidateCap`).

Fixtures: CVEs through `merge.Ingest` only, with `ingestScoredCVEs` (`dryrun_lookback_test.go`: CVSS 8.0, IDs `CVE-<year>-100000` upward). It restarts numbering at 100000 on every call, so each call in one test uses a different year. Do not use `ingestTargetedCVE`: it sets no CVSS score, and the rules keep their CVSS conditions. EPSS scores through the production query `generated.UpdateCVEEPSS` after the ingest, as `org_suspension_test.go`'s `ingestEPSS` does (do not edit that file). Remove `bulkInsertCVEs` from `evaluator_test.go` if nothing else calls it. The tests that read `metrics.AlertCandidateCapExceededTotal` stay serial (the counter is process-wide).

### Task 2.1 — `TestDryRun_CandidateCapFailClosed` (`evaluator_test.go`)

Cap 3 via `SetCandidateCap(3)`. Ingest 3 matching CVEs (`ingestScoredCVEs(..., 2025, 3, ...)`): DryRun is not partial, `MatchCount == 3`, the metric does not rise (exactly at the cap succeeds). Ingest a fourth (`ingestScoredCVEs(..., 2024, 1, ...)`): DryRun is partial, `MatchCount == 0`, `CandidatesEvaluated == 4` (cap plus one), the metric rose by exactly 1. Keep the doc comment's fail-closed statement; replace "5000" with the cap the test sets.

### Task 2.2 — Batch and EPSS over the cap (`evaluator_test.go`)

Cap 3 (chunk 3). `TestEvaluateBatch_RuleMatchingMoreThanCandidateCap`: 5 matching CVEs (one full chunk plus a remainder of 2); `EvaluateBatch`; assert exactly 5 `alert_events`, one per CVE (count distinct `cve_id` too), run status `complete`. `TestEvaluateEPSS_RuleMatchingMoreThanCandidateCap`: same with an EPSS score 0.9 written by `UpdateCVEEPSS` for each, an EPSS-only rule, `EvaluateEPSS`. Condition: one full chunk plus a remainder, every CVE firing once.

**Page crossing: decided by the orchestrator (2026-12-14, 08:50 UTC, recorded in DECISIONS.md).** The 5,100-row versions also cross the batch and EPSS candidate page (`candidatePageSize = 1000`, `evaluator.go:179,255` at `7e83f95f`) five times; five rows cross none. Both fixtures may shrink below one page, because page crossing is covered by other tests, under three conditions:

- a. `TestEvaluateBatch_PaginatesMultiplePages` (`evaluator_test.go:2178`) keeps 1,050 CVEs at the production `candidatePageSize`. No page-size setter, in this PR or for finding AN-4. If its seeding is made cheaper, it is still 1,050 rows through the production page.
- b. `TestBatchCandidates_PagesBothChangeDatesByDate` and `TestEPSSCandidates_PagesScoreAndRetractionDatesByDate` (`batch_candidates_test.go`) are unchanged.
- c. One end-to-end paging test is enough because batch and EPSS runs both reach the pager through the shared call that passes `candidatePageSize` (`evaluator.go:255` on dev). **Before shrinking, re-read that call after the fan-out PR merges.** If the two paths no longer share it, the EPSS small-cap test instead ingests 1,001 CVEs with `SetCandidateCap(1000)` and keeps its `testing.Short()` skip; record that in Deviations.

Activation pagination stays untouched.

### Task 2.3 — `TestDryRunLookback_CandidateCap` (`dryrun_lookback_test.go`)

Cap 5. Scale every count and keep every assertion: 30-day window holds 2 CVEs (counted, whole corpus partial); 150-day window holds those and 3 more, 5 = the cap, plus 1 published after now (look-back at the cap counts 5, not partial); 365-day window adds 1 more published by now, 6 > 5 (look-back partial, no counts, `Days`, `Since`, `Basis` as today). Whole corpus: 7 CVEs, partial, `CandidatesEvaluated == 6`. The cap warnings still name the org and each query path, and report `cap` 5. Remove the `testing.Short()` skips from each of the four tests that now seeds a handful of rows. If condition c of Task 2.2 sent the EPSS test to the 1,001-row fallback, that test keeps its skip. Its event count, distinct-CVE count and skip message then say 1,001.

**After this group:** review once from the perspective of the 5,000-row versions: list each property they proved and point at the assertion that proves it now. Any property without one is a defect.

## Phase 3 — Breaks, evidence, review, PR

**Execution Status:** ⬜ NOT STARTED

Commit before the breaks. Each break is applied, the named tests run through `test-targeted` and must go red, then the file is restored with `git checkout -- <file>`:

1. Chunking loop: evaluate only the first chunk (`break` after the first iteration of `evaluateRuleInChunks`). Expect Tasks 2.2 red.
4. Paging loop: return from `collectChanges` (`evaluator.go:993-1007` at `7e83f95f`; both initial scans and later change scans use it) after its first page. Expect `TestEvaluateBatch_PaginatesMultiplePages` and both two-row-page tests in `batch_candidates_test.go` red. This shows the page crossing the shrunk fixtures gave up is still tested.
2. Hard-coded limit: `Limit(5001)` in `candidateSelect`. Expect only Task 1.2 red. Tasks 2.1 and 2.3 stay green, because `runCandidateQuery` counts the overflow itself: the query still returns the fourth row. This is why the SQL-limit test exists.
3. Overflow check against the constant: `len(candidates) > candidateCap` in `runCandidateQuery`. Expect Tasks 2.1, 2.3 red.

Evidence for the PR body: before and after timing of the four tests; `diff-cases` before/after (no case removed; new cases listed); `--race --count 3` once on the new and changed tests; the whole `internal/alert` package once through `test-targeted --whole-package`, on the final commit before the PR opens. The orchestrator allowed this (2026-12-14). Send it one line before starting and wait for its answer: it and the fan-out session schedule whole-package runs of this package. Run it once only; read the log for failures, and run no second whole-package run without a relevant code change. CI's "Test: Other" job then runs the package under `-race`, and it must be green on the PR's head. Never use the keptingest tag for tests; `go vet -tags keptingest ./internal/alert`; `golangci-lint run --allow-parallel-runners ./internal/alert/...`; an implementation-log entry; one Astra PR review round at least.
