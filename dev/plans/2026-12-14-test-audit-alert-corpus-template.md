# Test audit: internal/alert corpus tests on the seeded template

**Goal:** the `internal/alert` tests that only read the seeded corpus take a clone of the corpus template (`testutil.NewCorpusDB(t)`, from PR #377) in place of a fresh database plus `testutil.SeedCorpus` (about 14 s each, mostly real rate-limit waits). The first `NewCorpusDB` in the test binary seeds the template once; every later call clones it in about 0.1 s.

**Architecture:** test-only change in `internal/alert`; no production code, no `internal/testutil` change. Each converted test replaces `tdb := testutil.NewTestDB(t)` plus `testutil.SeedCorpus(t, tdb)` with `tdb := testutil.NewCorpusDB(t)`, and nothing else.

**Tech Stack:** Go 1.27, testcontainers Postgres, `testutil.NewCorpusDB` (`internal/testutil/corpus.go:44`).

**Sources.**
- The orchestrator's assignment of unit U-alert-template (2026-12-14, 09:13 UTC).
- "Adopting `NewCorpusDB`" in `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 5: the first caller's cost, and the clock-written columns that hold the template's preparation time.
- `dev/plans/2026-12-14-test-audit-alert-corpus.md` (line 113 names the tests that move to the template).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round, independent (Codex collaborator, cross-model, turn 18 of the alert-notify review session): all five tests safe; its two corrections (timing control and method, the safety rationale) applied as specified, and its verdict needed no further round
**Overall:** Not started.

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Convert the corpus readers | ⬜ Not started | — | — |

### Deviations
- _None yet._

### Discoveries
- _None yet._

## Rules for every task

- Campaign rules: run tests only through `test-targeted` with named tests; never touch the files held by the fan-out-per-event work (`watchlist_cve_test.go` among them); never delete or weaken a test; commit before break tests and restore each break with `git checkout -- <file>`.
- BEFORE starting work: read `dev/testing-pitfalls.md`. BEFORE marking a task complete: run the tests green.
- If a converted test flakes, find the cause; never weaken an assertion. If a test turns out to depend on something a clone does not give it, it stays on the direct seed and the reason goes into Deviations.

## Phase 1 — Convert the corpus readers

**Execution Status:** ⬜ NOT STARTED

### Task 1.1 — The tests and why each may use a clone

Five tests are candidates. A sixth corpus caller, `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded` (`watchlist_cve_test.go:223`), is held and keeps `SeedCorpus`.

| Test | File | What it reads, and how |
|---|---|---|
| `TestDryRunLookback_SeededCorpus` | `dryrun_lookback_test.go:145` | dry-run with a fixed clock (`SetClock(lookbackNow)`), windows on fixture `date_published` |
| `TestKEVFields_SeededCorpus` | `kev_fields_test.go:136` | `activationMatches`: activation pages by CVE ID (`EvaluateActivation`, `getCVEsBatch(ctx, lastID, activationBatch)`, `evaluator.go:320-346` at `db792d41`) |
| `TestProductMatch_CandidateFormEqualsRangeForm` | `product_candidate_form_test.go:73` | the candidate and range forms of product rules, no clock |
| `TestProductMatch_SeededCorpus` | `product_match_test.go:331` | `activationMatches`, as above. It moves with the others: the orchestrator confirmed this at 09:40 UTC. "Stays on the corpus" in the earlier plan meant it is not replaced by targeted CVEs. The PR must state what activation does with `date_modified_canonical` and `date_first_seen` for this test |
| `TestProductMatch_SameAnswerOnEveryPath` | `product_match_test.go:383` | `ExecuteDSLQuery` paged to the end (keyset order on `date_modified_canonical`, but every row is returned), activation, and `DryRun` counts |

The two hazards named in the adoption notes:
- **Clock-written columns.** `date_modified_canonical`, `date_first_seen`, `date_match_inputs_changed`, `date_epss_updated`, `ingested_at` and `cve_fix_first_seen.first_seen_at` hold the template's preparation time in a clone. Before converting a test, the executor greps its body and helpers for those names, `time.Now`, `EvaluateBatch` and `EvaluateEPSS` (the batch and EPSS paths read change cursors), and confirms none asserts one of them relative to the test's own start. Initial scan at `db792d41`: none of the five calls the batch or EPSS path or asserts those columns.
  - Activation reads no clock-written column: `getCVEsBatch` pages `cves` by `cve_id` (`evaluator.go:1171-1190`), and the candidate query reads `cve_id`, `material_hash` and the description.
  - `ExecuteDSLQuery`, used by `SameAnswerOnEveryPath`, selects `date_modified_canonical` and `date_first_seen`, and orders its keyset by `(date_modified_canonical, cve_id)` (`internal/store/dsl_executor.go:32-33,169-182`). The test compares only the ID sets of all pages, and `cve_id` breaks ties, so the clone's shared timestamps change no set.

  - So no assertion of the five depends on the template's preparation time relative to the test's start.
  - Two tests add their own fixtures after the seed: `CandidateFormEqualsRangeForm` adds product rows (`product_candidate_form_test.go:73-82`) and `SameAnswerOnEveryPath` adds packages (`product_match_test.go:390-392`). Each writes only to its private clone, as it wrote only to its private seeded database.
  - The corpus-template parity test (`internal/testutil/corpus_test.go`) covers what a clone holds against a direct seed: material hashes, search rows, EPSS staging, and empty feed-state tables.

  Record the grep in the PR.
- **`feed_sync_state` and `feed_fetch_log`.** A clone has no rows in either, just as a direct seed has none. Confirm that no test reads them.

### Task 1.2 — Before-run with a control test

On `origin/dev`, in one `test-targeted` invocation: the five tests plus a control, `TestDryRunRule_RefusesNegativeLookback` (`dryrun_lookback_test.go:489-501`). The control creates an empty database and an org, then returns through the dry-run's early validation (`evaluator.go:465-468`). Every parallel test waits for the shared Postgres container's start, which varied from 6 s to 25 s between runs; the control's elapsed approximates that start.
- Not `TestEvaluatorRealtime_CPEWatchlistMatchesRunningOnPlatforms`: its work runs in four parallel children, and Go excludes their time from the parent.
- Report the group's wall-clock (the package elapsed) beside each test's elapsed. The five direct seeds overlap, and on the template side all first callers wait for one seed, so per-test times alone overstate or understate the saving.
- Repeat the same invocation a few minutes later for a timing pair.
- Add one non-race `--count 2` invocation of the same list. Within one process, its second iteration shows the warm cost: on the template side the template is then already seeded.

### Task 1.3 — The change

In each converted test, replace:

```go
tdb := testutil.NewTestDB(t)
testutil.SeedCorpus(t, tdb)
```

with:

```go
tdb := testutil.NewCorpusDB(t)
```

and nothing else. The tests are parallel already (PR #367); keep them so. If a comment near the change names `SeedCorpus` as the source of the data, reword it to name the corpus template.

### Task 1.4 — Evidence

- **After-runs:** the same invocations as Task 1.2 (two single runs a few minutes apart, and one `--count 2`). Record each test's elapsed against the control, and the group wall-clock. The first `NewCorpusDB` caller in the binary pays the template's seed, about 14 s; the others wait for it, then clone.
- **diff-cases:** SAME. **`--race --count 3`** on the converted tests once.
- **Break, one per converted file:** swap `NewCorpusDB` back to `NewTestDB` without the seed. The file's converted tests must go red, which shows they still need the corpus. Restore with `git checkout`.
- **golangci-lint** `--allow-parallel-runners ./internal/alert/...`; an implementation-log entry; an Astra PR review; CI green before the ready line.
- **In the PR body:** `watchlist_cve_test.go` still calls `SeedCorpus`, so a run of the whole package does one direct seed beside the template's seed.

**After this phase:** review once from the perspective of a reader who suspects a clone hides a fixture difference: does any converted test assert something a direct seed would give and a clone would not? Run further rounds only while the previous one produced material findings.
