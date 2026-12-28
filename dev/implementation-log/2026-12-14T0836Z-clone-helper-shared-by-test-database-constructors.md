# Clone helper shared by test database constructors

**Date:** 2026-12-14
**Branch:** `claude/test-audit-corpus-template`
**Plan:** `dev/plans/2026-12-14-corpus-template-plan.md`, Phase 2 (test-suite audit, infra area, corpus template unit)

## What was built

This change only moves code; nothing behaves differently. `NewTestDB` in `internal/testutil/postgres.go` is now `cloneDB(t, sharedCluster(t), templateDBName)`:
- `sharedCluster(t)` checks that `TestMain` called `Run`, starts the binary's cluster once, and returns it.
- `cloneDB(t, c, template)` is the former body of `NewTestDB`, with the template as a parameter. It creates the database and opens the superuser and app-role pools. Its cleanup closes the pools and then drops the database `WITH (FORCE)`.

`NewCorpusDB`, added in the next phase, clones the corpus template through the same `cloneDB`.

## Decisions

The two `*sql.DB` handles of a `TestDB` are still not closed, as before. Closing them is a separate fix unit of the audit, which finding INFRA-25 records.

## Quality checks

- `TestNewTestDB_IsolatedDatabasesShareOneCluster`, `TestNewTestDB_DropsDatabaseAtCleanup` and `TestCheckRunner_RequiresRun` pass: 4 cases (`20261214T083603Z-infra-u3-p2.jsonl` under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`).
