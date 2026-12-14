# Test audit fix unit: targeted CVEs for four `internal/alert` corpus tests

**Goal:** Replace `testutil.SeedCorpus` in four `internal/alert` tests with the few CVEs each test's assertions depend on, written through `merge.Ingest`, and make each parallel where nothing forces it to be serial. Add `t.Run` per row to the two `kev_fields_test.go` tests that loop over rows. Every test keeps its name and its assertions and gains a negative control. Baseline cost of the four tests: 95.1 s (36.50 + 30.46 + 14.10 + 14.07).

**Architecture:** Test-only change in `internal/alert`. No production code and no `internal/testutil` change. Findings AN-1 (five targeted replacements, minus `TestWatchlistCVE_AlreadyInKEVAlertsAfterAdded`, whose file is claimed) and AN-9 in `dev/test-suite-audits/2026-12-14/inventory-internal-alert.md`.

**Tech Stack:** Go 1.27 tests, `testutil.NewTestDB`, `merge.Ingest`, `testutil.GoldenPatch`, the campaign runner `test-targeted`.

**Executor:** this session ("Test audit: alert, notify, workers, small packages"), task by task. The campaign (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md` section 11) forbids starting Claude subagents, so the subagent-driven and parallel-agent strategies are not available; plan review is by the session's Codex collaborator (Astra, `codex-collab` session `cvert-testaudit-alert-notify`).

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

**Plan review:** ✅ COMPLETED 2026-12-14 — 1 round by Astra (`codex-collab` session `cvert-testaudit-alert-notify`, turn 3, finished normally; gpt-6.3-astra, high effort) in place of `plan-review-cycle`, whose Claude reviewers the campaign forbids; all findings applied
**Overall:** Phases 1-2 shipped (`3027630f`, `c37b0ecd`); Phase 3 in progress (PR open).

| Phase | Status | Ship SHA(s) | Notes |
|---|---|---|---|
| 1 — Before-runs | ✅ Shipped | — (measurement only) | log `runs/alert-notify/20261214T072310Z-alert-corpus-before.jsonl` |
| 2 — Targeted fixtures | ✅ Shipped | `3027630f`, `c37b0ecd` | branch `claude/test-audit-alert-corpus`; Task 2.4 dropped (see Deviations) |
| 3 — Evidence and PR | 🚧 In progress | — | breaks done; Astra PR review done (turn 4, no blocking findings, corrections applied); PR open |

### Deviations
- Task 2.4 dropped after review: `TestProductMatch_SeededCorpus` stays on the seeded corpus. The orchestrator relayed Astra's rule that an exact-set test stays on the corpus unless a smaller set demonstrably rejects the same records, and Astra's PR review found further near misses in the corpus (another Chrome CVE, `indy-node`). The targeted version and its breaks 5, 6 and 6a were reverted before the PR; the test moves to the seeded template with the other corpus tests.
- Task 3.2: break 5 is written as "the product name appears anywhere in the CPE" (any `:node.js:` segment, `target_sw` included), the simplest SQL that compares `target_sw` independently of vendor; break 8 ran against both KEV tests in one runner call.

### Discoveries
- With the targeted fixtures, `TestKEVFields_SeededCorpus` is the first serial test, so it now carries the package's container start (28.4 s in the after-run against 13.7 s before); the saving shows in the package elapsed (80.1 s to 30.7 s), not in that test.

## Constraints that hold for every task

- **Files.** Change only `internal/alert/dryrun_lookback_test.go`, `dryrun_unsaved_rule_test.go`, `product_match_test.go`, `stored_conditions_test.go`, `kev_fields_test.go`, and one new file `internal/alert/targeted_cves_test.go`. The files claimed by the fan-out-per-event work (`CAMPAIGN.md` section 3: `evaluator_test.go`, `activation_page_test.go`, `org_suspension_test.go`, `resolution_notification_test.go`, `reopen_event_test.go`, `match_inputs_recheck_test.go`, `watchlist_cve_test.go`, `late_binding_test.go`, `package_match_test.go`) are not edited. Helpers defined in them (`newTestEvaluator`, `createTestOrg`, `mustRule`, `activateRule`, `newLoggedEvaluator`, `getRuleStatus`, `getCursorHeldRuns`) may be called as they are today, and no new call to a helper in a claimed file is added beyond those the tests already make, so that a rename there cannot break more than it would today.
- **Seeding.** `merge.Ingest` with hand-crafted `feed.CanonicalPatch` values, or `testutil.GoldenPatch` where the test checks golden data. Never raw SQL for CVE rows (`dev/testing-pitfalls.md` section 7).
- **Assertions.** No assertion is removed or weakened. Where a seeded-corpus assertion compared against a value computed from the corpus (for example `wantControlEvents`), the computation stays and runs over the targeted CVEs.
- **Runs.** Only through `test-targeted go --cwd <worktree> --pkg ./internal/alert --run <names> --label alert-corpus-<what> --log-dir C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify`. No `go test` directly, no whole-package run. `--count 3 --race` only on the tests made parallel.
- **Pitfalls.** `dev/testing-pitfalls.md` section 7 (production code paths for seed data), section 9 (SeedCorpus vs hand-crafted fixtures), section 16 (database clocks are not ordered across transactions: no assertion may compare a Go clock with a database `now()`).
- **TDD in this unit.** The behaviour is unchanged; the red step is the break test of Phase 3 for each changed test, run against the changed test, restored with `git checkout -- <file>`.

## Phase 1 — Before-runs

**Execution Status:** ✅ SHIPPED on 2026-12-14 (measurement only, no commit)

### Task 1.1: record the case set and timing before the change

On the branch before any edit, run the six tests in one runner call (one line; the Bash tool, not PowerShell continuations):

```
/c/Users/Sam/.local/share/toolsmith/tools/bin/test-targeted go --cwd <worktree> --pkg ./internal/alert --label alert-corpus-before --log-dir 'C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify' --run TestDryRunRule_OtherOrgWatchlistMatchesNothing --run TestDryRunRule_UnsavedRuleWritesNoAlertEvents --run TestProductMatch_SeededCorpus --run TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed --run TestKEVFields_DateComparisons --run TestKEVFields_SeededCorpus
```

Keep the log path. `test-targeted cases --status --log <log>` gives the before case set. Note what else is running on the host (`test-targeted slots`, `codex-collab list`).

## Phase 2 — Targeted fixtures

**Execution Status:** ✅ SHIPPED at `3027630f` and `c37b0ecd` on 2026-12-14

BEFORE starting work: invoke `superpowers:test-driven-development`; read `dev/testing-pitfalls.md` sections 7, 9, 14 and 16.

### Task 2.1: helper file `internal/alert/targeted_cves_test.go`

New file, package `alert_test`, with the two ABOUTME lines. One helper:

```go
// ingestTargetedCVE runs one CVE through the merge pipeline as an NVD record with
// the given severity and publication date and a description that names no severity.
func ingestTargetedCVE(t *testing.T, ctx context.Context, tdb *testutil.TestDB, cveID, severity string, published time.Time)
```

It builds `feed.CanonicalPatch{CVEID: cveID, SourceID: cveID, Status: "Published", Severity: &severity, DatePublished: &published, DescriptionPrimary: &desc}` with `desc = "targeted fixture " + cveID` and calls `merge.Ingest(ctx, tdb.Store, patch, "nvd")`, failing the test on error. Severity values are upper case, as NVD sends them (`"CRITICAL"`, `"HIGH"`, `"LOW"`); rules compare `lower(cves.severity)` (CLAUDE.md, ARCH-46).

Do NOT add a second helper for golden patches; Task 2.4 calls `testutil.GoldenPatch` directly.

### Task 2.2: `TestDryRunRule_OtherOrgWatchlistMatchesNothing` (`dryrun_lookback_test.go:421`)

Current: `SeedCorpus`, then a watchlist of `CVE-2017-5638` and `CVE-2021-44228` in the owner org; the owner org's dry-run (look-back 10 years from `lookbackNow` = 2026-04-01) must match exactly the two; the caller org's dry-run, compiled for either org, must match none.

Desired: replace `testutil.SeedCorpus(t, tdb)` with three `ingestTargetedCVE` calls:

| CVE | Severity | Published | Role |
|---|---|---|---|
| `CVE-2017-5638` | `CRITICAL` | 2017-03-11 | listed |
| `CVE-2021-44228` | `CRITICAL` | 2021-12-10 | listed |
| `CVE-2025-90001` | `CRITICAL` | 2025-06-01 | negative control: critical, in the look-back window, not listed. A dry-run that ignored the watchlist would count three |

Add `t.Parallel()` as the first statement and remove the comment "Not parallel: the NVD golden fixtures set an environment variable." `ctx` may move above the ingestion calls (in Tasks 2.2, 2.3 and 2.5). Every other line stays. Parallel after the change: yes (own database, app-role evaluator built per test, no environment or process-wide state).

### Task 2.3: `TestDryRunRule_UnsavedRuleWritesNoAlertEvents` (`dryrun_unsaved_rule_test.go:28`)

Current: `SeedCorpus`; activation of a saved `criticalOrHigh` rule writes events; an unsaved compiled rule's dry-run, with and without a 365-day look-back, must report the activation's match count, a non-empty sample, a non-zero look-back total, and leave `alert_events` and `alert_rule_runs` row counts unchanged.

Desired: replace `SeedCorpus` with:

| CVE | Severity | Published | Role |
|---|---|---|---|
| `CVE-2025-90011` | `CRITICAL` | 2025-10-01 | in the 365-day window ending 2026-04-01 (it starts 2025-04-01) |
| `CVE-2025-90012` | `HIGH` | 2025-03-01 | outside the window: the whole-corpus count (2) and the look-back total (1) differ, as they did on the corpus, so a dry-run that applied the look-back to the whole-corpus part would fail (Astra) |
| `CVE-2025-90013` | `LOW` | 2025-12-01 | negative control: in the window, not critical or high |

Added assertions (strengthen, none removed): the activation matched exactly `CVE-2025-90011` and `CVE-2025-90012` (sorted), and with the look-back the look-back total is exactly 1. Without these, a severity regression that let `LOW` through both activation and dry-run would pass the equality check. The loop over the two option sets (`{}` and `{LookbackDays: 365}`) stays as it is, without `t.Run`; its rows are recorded in the PR body (`CAMPAIGN.md` section 7).

`t.Parallel()` first; remove the "Not parallel" comment. Parallel after the change: yes.

### Task 2.4: `TestProductMatch_SeededCorpus` (`product_match_test.go:331`)

Current: `SeedCorpus`, then checks on golden data: `CVE-2026-107832` (fastify, CNA only) has severity `LOW` and no `cve_cpe_matches` rows; a fastify rule with low matches it and without low does not; `nodejs:node.js` matches exactly `CVE-2026-111497` and `CVE-2026-56847`; `google:brotli` matches exactly `CVE-2026-111497`.

Desired: replace `SeedCorpus` with golden NVD and MITRE records only. The rules read `cve_cpe_matches` and `cve_cna_affected`, and only the NVD and MITRE adapters populate those (`CPEMatches` and `CNAAffected` are set only in `internal/feed/nvd/adapter.go` and `internal/feed/mitre/adapter.go`; `grep -rln 'CPEMatches\|CNAAffected' internal/feed --include='*.go'`). Other feeds hold related records (jsPDF in GHSA and Red Hat), but they cannot add product rows. Among the NVD and MITRE golden records, the three positives are the only ones that carry a matching CPE or CNA product (checked by Astra against the NVD page, the MITRE zip and the Node aliases in `internal/check/names.go`). For each CVE, ingest the NVD patch, then the MITRE patch where one exists, through `merge.Ingest(ctx, tdb.Store, testutil.GoldenPatch(t, feed, id), feed)`. Per-CVE NVD-then-MITRE order gives the same product rows as SeedCorpus's all-NVD-then-all-MITRE order: merge rereads every source of a CVE and resolves the union (`internal/merge/pipeline.go:174-181`, `resolve.go:323-341`).

| CVE | Feeds | Role |
|---|---|---|
| `CVE-2026-107832` | nvd, mitre | fastify, CNA only |
| `CVE-2026-56847` | nvd, mitre | node |
| `CVE-2026-111497` | nvd, mitre | brotli, NVD lists node |
| `CVE-2026-31938` | nvd | negative control: jsPDF whose vulnerable CPE has `node.js` as `target_sw` (`cpe:2.3:a:parall:jspdf:*:*:*:*:*:node.js:*:*`); a product rule comparing `target_sw` would match it |
| `CVE-2026-3909` | nvd, mitre | negative control: Google Chrome, the same vendor as Brotli (`google`); a product rule matching on vendor alone would match it under `google:brotli` |

The exact-set assertions keep their meaning over this smaller universe because every record that could put a product row for these rules in the database is in it. The test stays serial: `GoldenPatch(t, "nvd", ...)` calls `t.Setenv` (`internal/testutil/seedcorpus.go:184`). Keep the "Not parallel" comment; it is still true. Helper request H1a would free it.

Before writing the list into the test, confirm each `GoldenPatch` call finds its record (a missing one fails the test with "missing from ... golden fixtures", which is the check).

### Task 2.5: `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed` (`stored_conditions_test.go:21`)

Current: `SeedCorpus`; counts critical, non-rejected CVEs in the database as `wantControlEvents` (must be > 0); a control rule fires once per critical CVE; two rules with an unknown and a case-variant key are set to `error` with no events, are logged by key and rule ID, and no condition value appears in the log; the batch cursor is not held.

Desired: replace `SeedCorpus` with `CVE-2025-90021` (`CRITICAL`), `CVE-2025-90022` (`CRITICAL`) and `CVE-2025-90023` (`LOW`, negative control: the count query and the control rule must both exclude it), published 2025-06-01. The `wantControlEvents` query stays as written; add an assertion that it is exactly 2, so a query or fixture change that let the `LOW` CVE in cannot pass. Descriptions contain no severity word, so the "log holds a condition value" check (`critical`) stays meaningful.

`t.Parallel()` first. Parallel after the change: yes. The test reads the batch cursor `alert:batch` in its own database only.

### Task 2.6: `t.Run` per row in `kev_fields_test.go`

`TestKEVFields_DateComparisons` (line 19): wrap the loop body in `t.Run(tt.field+" "+tt.op+" "+tt.value, func(t *testing.T) {...})`, keeping the `t.Errorf` text. Subtests run one after another (they share an org and evaluator; no `t.Parallel` inside). `TestKEVFields_SeededCorpus` (line 136): `t.Run(tt.name, ...)`, sequential; it stays serial and keeps `SeedCorpus` (it moves to the seeded template in a later unit). The row count is unchanged: 14 and 3.

BEFORE marking Phase 2 complete:
1. Review the changed tests against `dev/testing-pitfalls.md`.
2. Run the six tests (Phase 3, Task 3.1) and confirm green.
3. If any assertion races or flakes, the fix is deterministic synchronisation, not a weaker assertion; if that cannot make it reliable, stop and report.

## Phase 3 — Evidence and PR

**Execution Status:** 🚧 IN PROGRESS — claimed 2026-12-14T07:36Z (branch `claude/test-audit-alert-corpus`)

### Task 3.1: after-runs

Same runner call as Task 1.1 with `--label alert-corpus-after`, run within minutes of the before-run where possible. Then `--count 3 --race` on the three tests made parallel (`TestDryRunRule_OtherOrgWatchlistMatchesNothing`, `TestDryRunRule_UnsavedRuleWritesNoAlertEvents`, `TestEvaluateBatch_StoredConditionWithUnknownKeyFailsClosed`) with `--label alert-corpus-race`.

`test-targeted diff-cases --before <before log> --after <after log>`: expected ADDED are the 17 new `kev_fields` subtests; REMOVED none; STATUS_CHANGED none.

### Task 3.2: break tests

For each, edit the production file, run only the affected test through the runner (`--label alert-corpus-break-<n>`), quote the failing line, then `git checkout -- <file>` and confirm `git status` is clean for that file.

| # | Test | Break | Expected red |
|---|---|---|---|
| 1 | `OtherOrgWatchlistMatchesNothing` | the watchlist subquery loses its CVE correlation (`internal/alert/dsl/compiler.go:213`), so any listed item admits every CVE | owner org: 3 matches, want 2 (the negative control) |
| 2 | `OtherOrgWatchlistMatchesNothing` | `dryRunTx` (`internal/alert/dryrun_tx.go:35`) sets `app.bypass_rls = 'on'` inside the transaction | the "compiled for the owning org" subtest: matches, want none. The caller-compiled subtest stays green, because its SQL names the caller's org (`compiler.go:209-213`); that is expected and is said in the PR |
| 3 | `UnsavedRuleWritesNoAlertEvents` | `DryRunRule` (`internal/alert/evaluator.go:465`) records its matches through the normal recording path (`evaluator.go:648-655`) and returns its error | the `DryRunRule` error assertion (`dryrun_unsaved_rule_test.go:52-53`): an unsaved rule has the nil rule ID and an event needs a real rule. If the recording path cannot be reached without a larger edit, fall back to a write on `e.db` after the read-only transaction and show the row-count assertion instead |
| 4 | `UnsavedRuleWritesNoAlertEvents` | `candidateSelect` (`evaluator.go:858-868`) applies `compiled.Where(candidateIDs)` only when candidate IDs are given, as if rule predicates applied to paged evaluation only. Activation passes IDs; the dry-run passes none | dry-run: 3 matches, want 2 |
| 5 | `ProductMatch_SeededCorpus` | the CPE branch (`internal/alert/dsl/sets.go:461`) also accepts a CPE whose `target_sw` equals the requested product, independently of vendor | `nodejs:node.js` also matches `CVE-2026-31938` |
| 6 | `ProductMatch_SeededCorpus` | the CNA branch (`sets.go:471`) and its arguments are removed from the product set (`sets.go:487-495`) | fastify with low: no match |
| 6a | `ProductMatch_SeededCorpus` | the CNA branch compares vendor only (`sets.go:473-474`, the product clause made true) | `google:brotli` also matches `CVE-2026-3909` |
| 7 | `StoredConditionWithUnknownKeyFailsClosed` | the enum `in` predicate compiles to always true (`compiler.go:281-286`) | control count assertion: want exactly 2, and control events 3 |
| 7a | `StoredConditionWithUnknownKeyFailsClosed` | unknown-member rejection is disabled (`internal/alert/dsl/parser.go:69-74,89-91`) | "rule status = active, want error" for both subtests |
| 8 | `KEVFields_DateComparisons` and `KEVFields_SeededCorpus` | time `eq` compiles to strict less-than (`compiler.go:267-268,327-328`) | the `eq` rows of both tables, now visible as subtests |

The exact edit for each break is chosen at execution time from the code as it is then, written into the PR body, and must be a change that a plausible bug could make. Do NOT commit a break.

### Task 3.3: lint, log entry, review, PR

`golangci-lint run --allow-parallel-runners ./internal/alert/...`. An entry in `dev/implementation-log/`. Astra review of the diff (at most three rounds; only rounds that finish normally count). PR to `dev` titled `test(alert): targeted CVEs instead of the seeded corpus in four tests`, body per `CAMPAIGN.md` sections 7 and 10: runner status lines and log paths, case-set diff, break tests with quoted red lines, before-and-after timing of the six tests from the same host state, which tests are parallel after the change and why one is not.

After completing Phase 3: review the batch once from a perspective the tasks did not apply (for example: could a targeted fixture let a future regression pass that the corpus would have caught?). Run further rounds only while the previous one produced material findings.
