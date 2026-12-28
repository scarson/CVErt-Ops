# Read-only org-scoped dry-run transaction

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 2: the read-only, org-scoped dry-run transaction with a statement timeout, and the 503 answer for that timeout)

## What was built

| Change | Where |
|---|---|
| `(e *Evaluator) dryRunTx(ctx, orgID uuid.UUID, statementTimeoutMS int, fn func(*sql.Tx) error) error`: begins a `ReadOnly` transaction, sets `SET LOCAL app.org_id` as `withOrgRawTxOptions` does, sets the statement timeout, runs fn, commits; rolls back on error and on panic. Never sets `app.bypass_rls`. | `internal/alert/dryrun_tx.go` |
| `dryRunStatementTimeoutMS = 10000` for production callers (plan task 3 wires it in). | `internal/alert/dryrun_tx.go` |
| `ErrDryRunTimeLimit`: `dryRunTx` returns fn's error wrapping it when the error is PostgreSQL `57014` (`query_canceled`) and ctx is still live. A cancelled or expired request context returns the error unchanged. | `internal/alert/dryrun_tx.go` |
| `problemTypeDryRunTimeLimit = "urn:cvert:error:dry_run_time_limit"`. | `internal/api/contract.go` |
| `writeDryRunFailure(w, r, err)`: `ErrDryRunTimeLimit` answers a typed 503 problem; any other error is logged and answers 500 "internal error". `dryRunHandler`'s error branch uses it; its behaviour is otherwise unchanged. | `internal/api/alert_rules.go` |
| DB tests run as the restricted app role: a write fails with `25006`; `app.org_id`, `app.bypass_rls`, `statement_timeout` and `transaction_read_only` inside the transaction; a 50 ms timeout over `pg_sleep(1)` is `ErrDryRunTimeLimit` with the PgError kept in the chain; a context cancelled during `pg_sleep` is not. | `internal/alert/dryrun_tx_test.go` |
| Unit test of the 503 and 500 answers (status, problem+json content type, `type`, logging). | `internal/api/dry_run_failure_test.go` |

## Decisions

- A statement timeout of 0 or less leaves the connection default in place, as `bypassTx` does: `SET LOCAL statement_timeout = 0` would remove the limit altogether.
- Only fn's error is classified. Errors from beginning the transaction, the `SET LOCAL` statements and commit are never the time limit.
- The time-limit error wraps both the sentinel and the PostgreSQL error (`%w: %w`), so callers can still inspect the SQLSTATE.
- The 503 answer is not logged: it reports a rule that is too expensive, not a server fault.

## Gotchas

- Docker Desktop's engine answered 500 on every request during the first test run (the "Docker Engine 500 on Windows" failure in the user CLAUDE.md); the DB tests ran after it was restarted.
- A read-only transaction still allows writes to temporary tables, so the write test uses `INSERT INTO alert_events`.

## Quality checks

- First run: both packages failed to compile (undefined helper, sentinel, constant and writer).
- Break test: with `ReadOnly` dropped and the 57014 mapping disabled, `RefusesWrites` (got 23502, want 25006), `ScopesToTheOrg...` (`transaction_read_only = "off"`) and `StatementTimeoutIsTheTimeLimitError` failed; the cancellation test passed, as it asserts the absence of the mapping. With a stub writer that always answered 500, `TestWriteDryRunFailure/time_limit` failed (got 500, want 503). Both restored.
- `go test ./internal/alert/ -count=1 -run DryRunTx -v`: 4 tests pass (5.9 s).
- `go test ./internal/api/ -count=1 -run TestWriteDryRunFailure -v`: 2 subtests pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
