# No-cursors check test shows the corpus was consulted

## What was built

| Item | Description |
|---|---|
| `TestCheckIntegration_GoldenCorpusNoCursors` (`internal/api/check_integration_test.go`) | Adds an assertion that the item's not-affected count is above zero. With no feed cursors the answer is `cannot_evaluate`/`data_incomplete`, but the evaluator first counts the advisories it evaluated, and the corpus's Node advisories are not affected for 24.22.1. Its existing incomplete-data assertions are unchanged. |

## Key decisions

- Before this change the test passed on an empty database (log `api-u1-break-nocursors-empty-before`). It asserted only incomplete-data flags, so it could not tell a fixed advisory on incomplete data from no advisory at all. The orchestrator authorized the added assertion on 2026-12-14. It is the same class as the `internal/api` tests in `FINDINGS.md` section 2.
- The count is the most direct evidence the response carries: a fixed advisory is counted, not listed (the complete-data subtest asserts the same count, `check_integration_test.go:263-271`).

## Quality checks

- **Break before** (`api-u1-break-nocursors-empty-before`): `SeedCorpus` removed → `STATUS: PASS`, `CASES: 2 (pass 2, …)`. This is the defect.
- **After** (`api-u1-p3-nocursors`): PASS.
- **Break after** (`api-u1-break-nocursors-empty-after`): the same edit → `check_integration_test.go:504: counts {Affected:0 CannotEvaluate:0 NotAffected:0 …}, want the corpus's Node advisories counted as not affected`, FAIL.
- Each break was undone with the Edit tool; `git diff` shows only the added assertion.
