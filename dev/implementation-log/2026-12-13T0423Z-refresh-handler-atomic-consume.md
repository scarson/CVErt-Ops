# Refresh handler atomic consume

> **Date:** 2026-12-13
> **Branch:** `claude/refresh-token-race-aa2b01`
> **Commits:** `80413386` (handler, tests, PLAN.md), `a608509d` (test goroutine cleanup)
> **Design:** PLAN.md §7.1, refresh cases 2 and 3 (consume the token atomically; a request that loses the consume is handled as a reuse of a used token, with the row read again)

## What was built

| Change | File | Description |
|---|---|---|
| Consume | `internal/api/auth.go` | `issueRefreshPair` signs the access and refresh JWTs, then calls `store.ConsumeRefreshToken` (stores the replacement and marks the old token used only if it is unused, in one transaction; added in `2026-12-13T0407Z-atomic-refresh-token-consume-store-method.md`). It returns `(out, consumed, err)`. Any error answers 500 with no cookies. |
| Used-token path | `internal/api/auth.go` | `refreshUsedToken`: grace window (advance to the replacement) or theft (increment `token_version`, emit `EventAuthTokenReuseDetected`, 401). Shared by a token read as used and a token that lost the consume. |
| Losing the consume, normal path | `internal/api/auth.go` | `refreshHandler` re-reads the presented token's row. Missing: 401 "unknown refresh token". Used: `refreshUsedToken`. Still unused: error log and 500, no retry. |
| Losing the consume, grace path | `internal/api/auth.go` | `refreshGrace` answers 401 "refresh token invalid", the same as when the replacement is found used. It does not run the grace path again on the replacement, so one presentation cannot advance the chain twice. |
| Tests | `internal/api/auth_test.go` | `TestRefreshConcurrentSameToken`, `TestRefreshLosesConsumeRace_TakesGracePath`, `TestRefreshLosesConsumeRace_ReplacementUsed`, `TestRefreshGraceLosesConsumeRace`. |
| Spec | `PLAN.md` §7.1 | Atomic consume in case 3, and the decision that reuse inside the grace window with no usable replacement answers 401 without revoking sessions. |

`MarkRefreshTokenUsed` stays; `logoutHandler` uses it. The refresh handler no longer calls it or `CreateRefreshToken`.

## Key implementation decisions

- **A third return value, not a sentinel error.** The two callers handle "not consumed" differently (re-read and take the used-token path, or answer 401), and both pass huma errors straight through. A `consumed` bool keeps the "not consumed" result separate from huma's error values.
- **Re-read the row, do not reuse the stale one.** After losing the consume, the handler decides grace or theft on the row as it is now, so `used_at` and `replaced_by_jti` are the winner's.

## Gotchas discovered

- **The concurrent test never raced until the database connections were opened first.** On the old handler it passed 20 of 20 runs. Timing showed both requests starting together and one finishing about 10 ms after the other: pgxpool opens connections on demand, and opening one took longer than a whole refresh, so the second request waited for a connection while the first finished. With four pool connections acquired and released before the barrier (and one pre-connected HTTP client per request), the old handler failed 20 of 20 runs with the two-chain symptom (token B unused).
- **Lock-wait substring.** The deterministic tests hold `SELECT ... FOR UPDATE` on a token row and wait in `pg_stat_activity` for a statement containing `MarkRefreshTokenUsedIfUnused` to wait on a lock. The helper is a copy of `waitForLockWait` in `internal/store/admin_delivery_test.go`, because that one is in the `store_test` package.

## Quality checks

- Red: on the old handler, the three deterministic tests failed (the losing request overwrote `replaced_by_jti` and answered 200); the concurrent test failed 20 of 20 runs with `-count=20` once connections were warmed (0 of 20 before warming). For the red run the lock-wait substring was `MarkRefreshTokenUsed`, which also matched the old unconditional update.
- `go test ./internal/api/ -run 'TestRefresh|TestLogout|TestChangePassword_InvalidatesRefreshTokens' -count=1`: 14 tests pass.
- `go test ./internal/api/ -run 'TestRefreshConcurrentSameToken$' -count=20`: 20 of 20 pass.
- `golangci-lint run --allow-parallel-runners ./internal/api/...`: 0 issues.
- Full suite not run.
