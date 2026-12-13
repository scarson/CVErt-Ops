# Shared lock-wait test helper

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Follows:** `2026-12-13T0413Z-refresh-token-consume-review-fixes.md` (review fixes to the `ConsumeRefreshToken` store method and its tests)

## What was built

| Change | File | Description |
|---|---|---|
| Helper | `internal/testutil/lockwait.go` | `(*TestDB).WaitForLockWait(t, ctx, queryName, finished)` polls `pg_stat_activity` every 10 ms, for up to 10 s, for another session of the test database whose statement text holds `queryName` and that waits on a lock. On each poll it also checks `finished` without blocking. If the channel is closed, the operation that should have waited has already returned, and the test fails at once with a message that says so. A nil `finished` never fires. |
| Callers | `internal/store/admin_delivery_test.go`, `internal/store/auth_test.go`, `internal/api/auth_test.go` | The store copy (`waitForLockWait`) and the API copy (`waitForRefreshTokenLockWait`) are deleted. `TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile` passes nil. `TestConsumeRefreshToken_ConcurrentUse` passes the channel closed when its consume goroutine returns. `refreshBehindRowLock` passes a channel closed when its request goroutine returns. |

## Correction to the review-fixes entry

`2026-12-13T0413Z-refresh-token-consume-review-fixes.md` says `_ConcurrentUse` "fails at once" if the consume returns before it waits on the row lock. That was wrong. The check was a single non-blocking receive, made right after the goroutine started and before the goroutine could reach the database, so it could never see a result. An early return still ended in the 10 s lock-wait timeout. This change removes that check: the helper now checks `finished` on every poll.

## Quality checks

- Mutation: with `ConsumeRefreshToken` returning `(false, nil)` before it opened a transaction, `_ConcurrentUse` failed with "the operation running MarkRefreshTokenUsedIfUnused returned before it waited on a lock". The run took 4.62 s, container start included, so the failure came before the 10 s deadline. The mutation was then reverted.
- `go test ./internal/store/ -run 'TestConsumeRefreshToken|TestAdmin' -count=1`: 10 tests pass, including `TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile`.
- `go test ./internal/api/ -run 'TestRefresh' -count=1`: 11 tests pass, including the 3 that use `refreshBehindRowLock` (`TestRefreshLosesConsumeRace_TakesGracePath`, `TestRefreshLosesConsumeRace_ReplacementUsed`, `TestRefreshGraceLosesConsumeRace`).
- `golangci-lint run --allow-parallel-runners ./internal/store/... ./internal/api/... ./internal/testutil/...`: 0 issues.
- Full suite not run.
