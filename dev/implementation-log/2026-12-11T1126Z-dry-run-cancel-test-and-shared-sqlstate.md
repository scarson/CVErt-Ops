# Dry-run cancellation test covers the context guard; one query_canceled constant

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 2 review fixes: the read-only, org-scoped dry-run transaction and its time-limit error)

## What was built

| Change | Where |
|---|---|
| `TestDryRunTx_CancelledRequestIsNotTheTimeLimitError` produces a real statement timeout (50 ms over `pg_sleep(1)`), cancels the request context after the query returns and before fn returns the error, and asserts the 57014 error is returned without `ErrDryRunTimeLimit`. | `internal/alert/dryrun_tx_test.go` |
| `store.SQLStateQueryCanceled = "57014"` replaces the two unexported copies of the code; `dryRunTx` and `writeCheckFailure` use it. | `internal/store/timeout.go`, `internal/alert/dryrun_tx.go`, `internal/api/check.go` |

## Decisions

- The constant lives beside `store.SetStatementTimeout`, which sets the timeout that reports this code. Both `alert` and `api` already import `store`; no other package holds pg error helpers.

## Gotchas

- pgx v5 returns plain `context.Canceled` when the context ends during a query, not a 57014 `PgError`. The previous version of the test, which cancelled during `pg_sleep`, therefore never reached the `ctx.Err() == nil` guard and stayed green without it.

## Quality checks

- Break test: with the `ctx.Err() == nil` guard removed, `TestDryRunTx_CancelledRequestIsNotTheTimeLimitError` failed ("cancelled request reported as the time limit"); restored.
- `go test ./internal/alert/ -count=1 -run DryRunTx -v`: 4 tests pass.
- `go test ./internal/api/ -count=1 -run 'TestWriteDryRunFailure|TestWriteCheckFailure' -v`: 2 tests (9 subtests) pass; `TestWriteCheckFailure/statement_timeout` covers the constant's use in `check.go`.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/... ./internal/store/...`: 0 issues.
