# NewTestDB handles: break test and after-run

**Date:** 2026-12-14
**Branch:** `claude/test-audit-testdb-close-handles`
**Plan:** `dev/plans/2026-12-14-testdb-close-handles-plan.md` (test-suite audit, infra area, D8 unit 4)

## Break test

The break test ran after the change was committed as `c6caf3b5`, from a clean tree, and was restored with `git checkout`. The cleanup closed only the superuser handle. `TestNewTestDB_ClosesStoreHandlesAtCleanup` then failed on the one left open: `ping app-role handle after its test = closed pool, want sql: database is closed` (`20261214T094949Z-infra-u4-break.jsonl`).

## After-run

- The baseline list plus the new test: 76 cases pass (`20261214T095006Z-infra-u4-after.jsonl`).
- `diff-cases` against the baseline (`20261214T094447Z-infra-u4-before.jsonl`): REMOVED 0, ADDED 2 (the test and its subtest), STATUS_CHANGED 0.

The plan's status table and banner record the commit.
