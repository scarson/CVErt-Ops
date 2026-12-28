# Refresh consume failure test and lock-wait bounds

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `5e5b750a`
> **Follows:** `2026-12-13T0435Z-refresh-race-test-review-fixes.md` (exact-set row checks and bounded waits in the refresh race tests)

## What was built

| Change | File | Description |
|---|---|---|
| 500 contract test | `internal/api/auth_test.go` | `TestRefreshConsumeFails_NoCookies`: the consume fails with a foreign-key error and the refresh answers 500, sets no cookies, stores no row, and logs one `refresh: consume old token` error. |
| All cookies recorded | `internal/api/auth_test.go` | `refreshResult.setCookies` holds every Set-Cookie header; the 401 and 500 paths require none. |
| Lock helper | `internal/api/auth_test.go` | `refreshBehindLock` takes the lock query, its argument and the waiting statement's name; `refreshBehindRowLock` uses it with the prefix `MarkRefreshTokenUsed`. |
| Pool warm-up | `internal/api/auth_test.go` | `openPoolConnections` acquires with a 10 s deadline and releases every connection in a deferred loop. |
| Poll bound | `internal/testutil/lockwait.go` | `WaitForLockWait` runs every poll query under one context with its 10 s deadline. |
| Wording | `internal/store/queries/auth.sql`, `internal/store/generated/auth.sql.go`, `PLAN.md` §7.1 | No matching row means the token was used or no longer exists. |

## Key implementation decisions

- **Forcing a database error without fakes.** The test holds `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`. The consume's replacement insert needs a key-share lock on that row for its foreign key, so it waits (`WaitForLockWait` on `-- name: CreateRefreshToken`, which only the insert's text holds). The test deletes the user (cascading to `refresh_tokens`) and commits, and the insert fails with SQLSTATE 23503. This was confirmed to block under the server's READ COMMITTED transactions.
- **The 500 test is not parallel.** It replaces the default slog logger to check the error it logs, as `TestDryRun_StatementTimeoutAnswersTimeLimit` does.
- **Prefix match for the lock wait.** `MarkRefreshTokenUsed` matches the consume's `MarkRefreshTokenUsedIfUnused` and the unconditional `MarkRefreshTokenUsed`, which updates the same row, so the loser-path tests reach their behavioural assertions against either handler.

## Gotchas discovered

- `huma` drops a handler's output when it returns an error, so a handler cannot set cookies on a 500. The mutation that matters is one that turns a failed consume into a success.

## Quality checks

- Mutation: `issueRefreshPair` returned cookies with `consumed=true, err=nil` when the consume failed. `TestRefreshConsumeFails_NoCookies` failed (200, want 500). Reverted.
- Old handler: with `dev`'s `internal/api/auth.go` in place, `TestRefreshLosesConsumeRace_ReplacementUsed` failed (200, want 401), `_TakesGracePath` failed on token A's `replaced_by_jti` and token X unused, and `TestRefreshGraceLosesConsumeRace` failed (200, want 401). Restored with `git checkout`.
- Injected failure: a `t.Fatalf` after the second acquire in `openPoolConnections` failed the concurrent test in 3.8 s, without the pool's Close hanging. Removed.
- The `WaitForLockWait` deadline path was not exercised by a test.
- `go test ./internal/api/ -run 'TestRefresh|TestLogout' -count=1`: 14 pass.
- `go test ./internal/api/ -run 'TestRefreshConcurrentSameToken$' -count=20`: 20 of 20 pass.
- `go test ./internal/store/ -run 'TestConsumeRefreshToken|TestAdminBulkRetryFailed' -count=1`: 8 pass.
- `go test ./internal/testutil/ -count=1`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/... ./internal/testutil/...`: 0 issues.
- Full suite not run.
