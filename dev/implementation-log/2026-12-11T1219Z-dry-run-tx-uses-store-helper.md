# Dry-run transaction uses the store's org-scoped helper; pitfalls doc matches the code

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pitfall-check fixes for the dry-run transaction)

## What was built

| Change | Where |
|---|---|
| `orgRawTx(ctx, db *sql.DB, orgID, opts, fn)` holds the body of `withOrgRawTxOptions` (begin with opts, rollback on panic, `SET LOCAL app.org_id`, run fn, commit); `withOrgRawTxOptions` calls it with the Store's DB. Behaviour unchanged. | `internal/store/store.go` |
| `store.OrgReadOnlyTx(ctx, db, orgID, statementTimeoutMS, fn)`: a read-only transaction with `app.org_id` set, no RLS bypass, and `SetStatementTimeout` when the timeout is > 0. For read-only org-scoped queries run with a stdlib DB handle outside the Store (the alert rule dry-run). | `internal/store/store.go` |
| `Evaluator.dryRunTx` keeps its signature and calls `store.OrgReadOnlyTx`, adding only the mapping of fn's SQLSTATE 57014 (while ctx is live) to `ErrDryRunTimeLimit`. Its copy of the transaction code and its recover defer are gone. | `internal/alert/dryrun_tx.go` |
| `TestOrgReadOnlyTx_ZeroTimeoutKeepsTheConnectionDefault`: over a `*sql.DB` whose connections have `statement_timeout = 7000` (as `cmd/cvert-ops` sets from `DB_STATEMENT_TIMEOUT_MS`), a timeout of 0 leaves `7s` in place; `app.org_id` is set and the transaction is read-only. The `TestDryRunTx_*` tests never pass 0, so this case had no coverage. | `internal/store/org_read_only_tx_test.go` |
| DB-17's helper table, the DB review checklist and AUTH-12's fix describe `store.OrgReadOnlyTx` / `dryRunTx` (org-scoped, read-only, 10 s timeout, no bypass) in place of a `readTx` that set no `app.org_id` and does not exist in the code. AUTH-12 names `TestDryRunRule_OtherOrgWatchlistMatchesNothing` and `TestDryRunTx_RefusesWrites` as the guarding tests. | `dev/implementation-pitfalls.md` |

## Decisions

- The 57014 mapping wraps fn inside the `OrgReadOnlyTx` call, not the call's returned error, so it applies to fn's errors only, as before: a failure of the `SET LOCAL` statements or of commit is returned unmapped.
- No store test for a positive timeout: `TestDryRunTx_ScopesToTheOrgWithoutBypassAndSetsTheTimeout` and the two timeout tests already cover it through `dryRunTx`.

## Gotchas

- The test containers' connections have `statement_timeout = 0`, so a test of "0 keeps the default" over `tdb.DB()` cannot tell an unset timeout from `SET LOCAL statement_timeout = 0`. The store test opens its own `*sql.DB` with a 7000 ms connection default.

## Quality checks

- Red: the store test failed to compile (`undefined: store.OrgReadOnlyTx`) before the helper existed.
- Break test: with the guard changed to `>= 0`, the store test failed (`expected "7s"`, `actual "0"`). Restored afterwards.
- `go test ./internal/store/ -count=1 -run 'TestOrgReadOnlyTx|TestSetStatementTimeout'`: 2 tests pass.
- `go test ./internal/alert/ -count=1 -run 'DryRunTx|DryRunRule'`: 8 tests pass, the `TestDryRunTx_*` tests unchanged.
- `go build ./...`: ok. `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/store/...`: 0 issues.
