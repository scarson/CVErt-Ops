# Atomic refresh token consume store method

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `b4c4df60`
> **Design:** PLAN.md §7.1, refresh case 3 (consume the token and insert its replacement in one transaction, with `used_at IS NULL` in the update)

## What was built

| Change | File | Description |
|---|---|---|
| Query | `internal/store/queries/auth.sql`, `internal/store/generated/auth.sql.go` | `MarkRefreshTokenUsedIfUnused :one`: `UPDATE refresh_tokens SET used_at = now(), replaced_by_jti = $2 WHERE jti = $1 AND used_at IS NULL RETURNING jti`. |
| Store method | `internal/store/auth.go` | `ConsumeRefreshToken(ctx, oldJTI, newJTI, userID, tokenVersion, expiresAt) (bool, error)`. In one `withBypassTx` transaction it inserts the replacement with the existing `CreateRefreshToken` query, then runs the conditional update. No row returned rolls back, replacement included, and reports `(false, nil)`. The doc comment states the result contract, including that an error from the commit leaves the outcome unknown. |
| Tests | `internal/store/auth_test.go` | `TestConsumeRefreshToken_Sequential`, `_InsertFails`, `_ConcurrentUse`. |

The refresh handler in `internal/api` does not call the method yet; that is a separate change. `MarkRefreshTokenUsed` is unchanged, since logout uses it.

## Key implementation decisions

- **Unexported sentinel for the rollback.** `withBypassTx` rolls back when fn returns an error and returns that error unwrapped. fn maps `sql.ErrNoRows` from the update to `errRefreshTokenUsed`, and the method maps that to `(false, nil)` with `errors.Is`. A dedicated sentinel keeps the "already used" result from being confused with a no-rows error from any other statement.
- **Insert before update.** `replaced_by_jti` references `refresh_tokens(jti)`, so the replacement row must exist before the update names it. The second, losing consume therefore writes a row and must roll it back; the sequential test checks that the row is gone.
- **Contention test reuses `waitForLockWait`** from `internal/store/admin_delivery_test.go` (same `store_test` package). It matches the substring `MarkRefreshTokenUsedIfUnused`, which appears only in the sqlc `-- name:` comment at the start of the store's query text, not in the test's own statements.

## Gotchas discovered

- **The contention test cannot pass without contention.** The test holds `SELECT ... FOR UPDATE` on the old token's row and waits until `pg_stat_activity` shows the consume's update waiting on a lock before it uses the token and commits. The replacement insert does not block on that lock (it takes a key-share lock on the users row only), so the update is the statement observed waiting.
- **Goroutine cleanup.** The test's cleanup rolls back the locking transaction and waits for the consume goroutine to finish, so a failed assertion before the commit does not leave the goroutine running against a dropped database.

## Quality checks

- `go test ./internal/store/ -run 'TestConsumeRefreshToken|TestRefreshTokenCRUD' -count=1`: 4 tests pass. The new tests failed to compile before the method existed.
- `go test ./internal/store/ -run 'TestConsumeRefreshToken_ConcurrentUse' -count=20`: 20 of 20 pass.
- Break test: with `AND used_at IS NULL` removed from the generated query, `_Sequential` and `_ConcurrentUse` fail (both consumes report `true`, and the losing replacement row is stored); `_InsertFails` passes, as expected. Restored afterwards.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
- Full suite not run.
