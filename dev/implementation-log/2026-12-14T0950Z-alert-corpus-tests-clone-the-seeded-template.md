# Alert corpus tests clone the seeded template

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-alert-template`
> **Plan:** `dev/plans/2026-12-14-test-audit-alert-corpus-template.md` (test-suite audit unit U-alert-template)

## What was built

Five tests in `internal/alert` take `testutil.NewCorpusDB(t)` (PR #377) in place of `testutil.NewTestDB(t)` and `testutil.SeedCorpus(t, tdb)`. Nothing else changes:
- `TestDryRunLookback_SeededCorpus`
- `TestKEVFields_SeededCorpus`
- `TestProductMatch_CandidateFormEqualsRangeForm`
- `TestProductMatch_SeededCorpus`
- `TestProductMatch_SameAnswerOnEveryPath`

`watchlist_cve_test.go`, held by the fan-out-per-event work, still calls `SeedCorpus`, so a run of the whole package does one direct seed beside the template's seed.

## Key implementation decisions

- **No clock-written column is asserted.** None of the five calls the batch or EPSS path, which reads the change cursors.
  - The dry-run uses a fixed clock and fixture `date_published`.
  - Activation, used by three of the tests, pages `cves` by `cve_id` (`getCVEsBatch`, `evaluator.go:1171-1190`) and reads neither `date_modified_canonical` nor `date_first_seen`.
  - `ExecuteDSLQuery`, used by `SameAnswerOnEveryPath`, selects both columns and orders its keyset by `(date_modified_canonical, cve_id)` (`internal/store/dsl_executor.go:32-33,169-182`). The test compares only the ID sets of all pages, with `cve_id` breaking ties.
  - No test reads `feed_sync_state` or `feed_fetch_log`.
- **Fixtures written after the seed stay private.** `CandidateFormEqualsRangeForm` adds product rows and `SameAnswerOnEveryPath` adds packages, each to its own clone.

## Quality checks

Logs are in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\alert-notify\`. Each run had the five tests plus the control `TestDryRunRule_RefusesNegativeLookback`, which takes an empty database and returns early, so its time is about the shared container's start.

| Run | Five tests (each) | Control | Package |
|---|---|---|---|
| Before A (dev `db792d41`), `093909Z-tmpl-before-a` | 25.5-26.8 s | 6.3 s | 28.0 s |
| After A, `094125Z-tmpl-after-a` | 18.3-19.4 s | 4.5 s | 20.7 s |
| Before B (dev `cad7e3b8`), `094534Z-tmpl-before-b` | 18.6-19.6 s | 4.3 s | 20.6 s |
| After B, `094559Z-tmpl-after-b` | 28.3-29.3 s | 9.0 s | 30.4 s |
| Before, `--count 2`, second iteration (`094000Z-tmpl-before-count2`) | 14.9-16.7 s | 0.2 s | 38.5 s for both |
| After, `--count 2`, second iteration (`094200Z-tmpl-after-count2`) | 0.27-1.53 s | 0.25 s | 23.9 s for both |

- **What the timings show.** A single cold run of these five alone costs about the same on both sides. The five direct seeds run in parallel and overlap, and on the template side every first caller waits for the one template seed. The cold timings are inconclusive: the container start varied between runs (the control went from 4.3 s to 9.0 s) and the seeds overlap. The saving appears once the template exists: each later test costs 0.3 to 1.5 s in place of about 15 s, and a package run does one seed for these five instead of five.
- **diff-cases:** SAME (`tmpl-before-a` against `tmpl-after-a`).
- **`--race --count 3`:** PASS (`094417Z-tmpl-race3`).
- **Break tests,** one per file: `NewCorpusDB` swapped back to an empty `NewTestDB`, each restored with `git checkout`. All red:
  - `TestDryRunLookback_SeededCorpus`;
  - `TestKEVFields_SeededCorpus`;
  - `TestProductMatch_CandidateFormEqualsRangeForm`;
  - `TestProductMatch_SeededCorpus` and five subtests of `SameAnswerOnEveryPath` (`tmpl-break-*`).
- **golangci-lint** `--allow-parallel-runners ./internal/alert/...`: 0 issues.
