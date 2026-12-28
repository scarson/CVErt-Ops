# Store corpus readers on NewCorpusDB

**Campaign:** test-suite audit of 2026-12-14 (`dev/test-suite-audits/2026-12-14/CAMPAIGN.md`), area store-data, unit U-store-2. Plan: `dev/plans/2026-12-14-store-corpus-db-adoption-plan.md`. Commit `664b3e49` on branch `claude/store-corpus-db-adoption`.

## What was built

`TestReadCheckCandidates_EnrichmentFromCorpus`, `TestReadCheckCandidates_KEVRansomwareUseFromCorpus` (`internal/store/check_test.go`) and `TestExecuteDSLQuery_EmptySeverityLists` (`internal/store/dsl_executor_test.go`) call `testutil.NewCorpusDB(t)` instead of `NewTestDB` followed by `SeedCorpus`. None of them depends on a clock-written column, `feed_sync_state` or `feed_fetch_log`: the check path queries `feed_sync_state` but the tests discard those rows, and the DSL path reads clock-written columns but the test compares only CVE IDs, as a set, so the page order by `date_modified_canonical` does not matter either. No production code changed. `internal/merge` keeps `SeedCorpus`.

## Evidence

Logs in `C:\Users\Sam\.local\state\cvert-test-audit\2026-12-14\runs\store-data\`, the three tests plus the database-only control `TestSetStatementTimeout_CancelsSlowQuery` in each invocation.

| Run | Package elapsed | Control test | Log |
|---|---:|---:|---|
| before | 18.36 s | 4.21 s | `20261214T102511Z-store-u2-before-1` |
| after | 18.18 s | 3.98 s | `20261214T102550Z-store-u2-after-1` |
| before (worktree at `origin/dev`) | 17.80 s | 3.92 s | `20261214T102611Z-store-u2-before-2` |
| after | 28.38 s | 7.43 s | `20261214T102634Z-store-u2-after-2` |

No saving on this set: the first `NewCorpusDB` call of a binary pays one full seed, and the other two tests wait for it, as the three seeds ran in parallel before. The last run was probably under host load: its control test took about twice as long. The change removes seeding work: in an unsharded run of the package, two of three seeds; in CI, where the two check tests and the DSL test run in different shards and so different binaries, one seed across the two. A package-level saving is not shown here; the orchestrator's package runs after merge measure it.

- Case set: `diff-cases` SAME (4 cases).
- `--race --count 3`: PASS (`20261214T102723Z-store-u2-race3`).
- Break tests, restored with `git checkout --`: `NewCorpusDB` swapped back to `NewTestDB` in `check_test.go` (`check_test.go:456` and `:484`, "find a seeded CVE ...: sql: no rows in result set") and in `dsl_executor_test.go` (`:351`, "corpus has 0 visible CVEs").
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.

Full suite: not run since `36c52358` (the campaign runs targeted tests).
