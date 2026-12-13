# Refresh token consume review fixes

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `6328dac9`
> **Follows:** `2026-12-13T0407Z-atomic-refresh-token-consume-store-method.md` (the `ConsumeRefreshToken` store method and its tests)

## What was built

| Change | File | Description |
|---|---|---|
| Doc comment and sentinel | `internal/store/auth.go` | `(false, nil)` also covers an old token with no row, because the conditional update matches nothing in both cases. The doc comment says "already used or does not exist", and the rollback sentinel is `errRefreshTokenNotConsumable`. The comment also states that the lock-wait behaviour relies on READ COMMITTED: under REPEATABLE READ the waiting update fails with a serialization error, and the method returns `(false, err)` with nothing stored. |
| Parameter helper | `internal/store/auth.go` | `refreshTokenParams` builds `CreateRefreshTokenParams` for `CreateRefreshToken` and `ConsumeRefreshToken`, with the one `int32` conversion and its `gosec` suppression. |
| Tests | `internal/store/auth_test.go` | `TestConsumeRefreshToken_UnknownToken` (random old JTI: `(false, nil)`, no replacement row). `_InsertFails` asserts a `*pgconn.PgError` with code `23503` through `errors.As`. `_ConcurrentUse` fails at once, with the returned values, if the consume returns before it is observed waiting on the row lock, instead of timing out after 10 s in `waitForLockWait`. |

## Quality checks

- The new assertions describe existing behaviour, so they passed before the change. To confirm they can fail, a temporary mutation that treated no row as consumed failed `_UnknownToken` with `(true, nil)`, and one that wrapped errors with `%v` failed the SQLSTATE assertion. Both mutations were then removed.
- `go test ./internal/store/ -run 'TestConsumeRefreshToken|TestRefreshTokenCRUD' -count=1`: 5 tests pass.
- `go test ./internal/store/ -run 'TestConsumeRefreshToken_ConcurrentUse' -count=20`: 20 of 20 pass.
- `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
- Full suite not run.
