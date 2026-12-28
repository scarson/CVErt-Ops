# NewTestDB closes its store handles at cleanup

**Date:** 2026-12-14
**Branch:** `claude/test-audit-testdb-close-handles`
**Plan:** `dev/plans/2026-12-14-testdb-close-handles-plan.md` (test-suite audit, infra area, D8 unit 4; finding INFRA-25)

## What was built

`cloneDB` in `internal/testutil/postgres.go` is shared by `NewTestDB` and `NewCorpusDB`. Each of its two stores opens a `*sql.DB` over its pool with `store.New(pool)`, and `cloneDB` now closes both handles at cleanup:
- The cleanup is registered after the two pool cleanups, so it runs first. The whole cleanup order is: the two handles, the app-role pool, the superuser pool, then the database drop.
- A failed close is reported with its role, superuser or app-role.

Before this change, closing the pool left the `*sql.DB` open, because pgx's `OpenDBFromPool` does not close it. Each handle kept a `database/sql` connection-opener goroutine alive until the binary exited, so every call left one pair behind.

## Tests

`TestNewTestDB_ClosesStoreHandlesAtCleanup` keeps both handles from a subtest's `TestDB` and pings each during the subtest. After the subtest, it requires each `Ping` to fail with `sql: database is closed`. If the subtest did not run to the end, it stops before touching a nil handle.

## Quality checks

- Red (`20261214T094827Z-infra-u4-red.jsonl`): both handles answered `closed pool`, the pool's error, which shows the handles stayed open.
- Green: 8 cases (`20261214T094857Z-infra-u4-green.jsonl`). These are the new test, both `NewTestDB` tests, `TestNewCorpusDB_DropsDatabaseAtCleanup` and `TestNewCorpusDB_ClonesArePrivate`.
- `golangci-lint run ./internal/testutil/...`: 0 issues.
- Logs are under `C:/Users/Sam/.local/state/cvert-test-audit/2026-12-14/runs/infra/`. The break test follows this commit.
