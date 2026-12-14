# Parallel subtests for the two slow check property tests

> **Date:** 2026-12-14
> **Branch:** `claude/test-audit-check-parallel`
> **Plan:** `dev/plans/2026-12-14-test-audit-memlimit-worker-check-small.md`, Phase 3 (test-suite audit findings AN-14, AN-15, AN-16 in `dev/test-suite-audits/2026-12-14/inventory-internal-check.md`)

## What was built

| Test | Change |
|---|---|
| `TestCNAOrdersNeverPlaceADottedNumberBelowNumericOrder` | The 592 rows run in eight parallel subtests (`rows/000-073` to `rows/518-591`), each against every version under all six orders. Each records its counts in its own slot; the parent checks that all 350,464 ordered pairs were compared and that every order compared some pair |
| `TestEvaluateLeavingOutRowsBelowChangesNoAnswer` | One parallel subtest per request (`requests/00` to `requests/18`); the parent sums the counts its thresholds read |
| `TestCPEProductKey`, `TestFixMajor`, `TestSplitCPE`, `TestParseProductValueAccepts`, `TestParseProductValueRefuses`, `TestNextPrefix`, `TestIsOtherProduct` | One parallel subtest per row, named by row index |

## Key implementation decisions

- **Split by rows, not by order.** Splitting the property test by version order would call `NumericOrder` six times per pair; splitting the rows keeps one reference comparison per pair (Astra).
- **One result slot per subtest**, summed after a non-parallel group wrapper returns, so no counter is shared between goroutines.
- **Row-index subtest names**, because several inputs are empty, 250 characters long, or hold escapes that make poor test names; the failure messages still name the input.

## Quality checks

- **Tests** through `test-targeted`, the nine tests: package elapsed 6.63 s before and 4.28 s after; with `--race`, 83.35 s before and 37.74 s after. 9 cases before, 111 after (102 subtests added, none removed); rows per table unchanged.
- **Comparison counts:** with a temporary `t.Logf`, the old and the new property test report the same per-order counts (`semver` 341,056, every other order 350,464).
- **Break tests:** `NumericOrder` reversing one known pair; the parent dropping one slot from the sum; `CPERowBelow` treating a row that starts or ends at the floor as below it. Each red; each restored.
- **golangci-lint** `--allow-parallel-runners ./internal/check/...`: 0 issues.
- **Full suite:** not run since `16a78dca`.
