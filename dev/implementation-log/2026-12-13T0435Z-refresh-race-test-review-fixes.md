# Refresh race test review fixes

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `f46c8e5b`
> **Follows:** `2026-12-13T0423Z-refresh-handler-atomic-consume.md` (refresh handler calls `ConsumeRefreshToken`; a request that loses the consume takes the used-token path)

## What was built

| Change | File | Description |
|---|---|---|
| Exact-set row checks | `internal/api/auth_test.go` | The four refresh race tests snapshot the user's refresh token JTIs before the request starts and compare the final set with `maps.Equal` against the snapshot plus the rows the test inserted (X or Z) and any token the request issued. |
| Bounded waits | `internal/api/auth_test.go` | `refreshRaceTimeout` (10 s): request contexts carry it as a deadline, `receiveRefreshResult` reads results with a select on it, and `refreshBehindRowLock`'s cleanup waits at most that long for its request. |
| Helpers | `internal/api/auth_test.go` | `loginForRefresh` (register, login, refresh token, JTI, token_version), `withJTIs` (copy of a JTI set plus extra JTIs), `testJWTSecret` replacing the `"regtestsecret"` literal in this file. |
| Doc comment | `internal/api/auth.go` | `refreshUsedToken` states when the grace window answers 401. |
| Fail-fast lock wait | `internal/store/admin_delivery_test.go` | `TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile` passes a `finished` channel to `WaitForLockWait`. |

## Key implementation decisions

- **Snapshot before the request, not after the lock is released.** A snapshot taken after the test's commit already contains any row the request committed before it blocked, so a count comparison against it cannot detect that row.
- **`finished` stays nil until the request goroutine starts.** `refreshBehindRowLock` registers its cleanup before taking the row lock; if the test fails before the goroutine starts, the cleanup only rolls back and does not wait for a channel nobody will close.

## Gotchas discovered

- None beyond the weakness above.

## Quality checks

- Mutation: `issueRefreshPair` temporarily stored an extra refresh token with `CreateRefreshToken` before calling `ConsumeRefreshToken`. With the old checks, `TestRefreshLosesConsumeRace_TakesGracePath`, `_ReplacementUsed` and `TestRefreshGraceLosesConsumeRace` passed. With the new checks all four race tests failed on the row set. Reverted with `git checkout -- internal/api/auth.go`.
- `go test ./internal/api/ -run 'TestRefresh|TestLogout|TestChangePassword_InvalidatesRefreshTokens' -count=1`: 14 pass.
- `go test ./internal/api/ -run 'TestRefreshConcurrentSameToken$' -count=20`: 20 of 20 pass.
- `go test ./internal/store/ -run 'TestAdminBulkRetryFailed|TestConsumeRefreshToken' -count=1`: 8 pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/... ./internal/store/... ./internal/testutil/...`: 0 issues.
- Full suite not run.
