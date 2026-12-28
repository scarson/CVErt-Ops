# Unsaved-rule dry-run entry point writes no alert_events

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (task 4: evaluator function taking a compiled rule with no rule ID, for the unsaved-rule dry-run endpoint)

## What was built

| Change | Where |
|---|---|
| `TestDryRunRule_UnsavedRuleWritesNoAlertEvents`: over the seeded corpus, a saved rule's activation first writes events; then `DryRunRule` with a rule compiled with `uuid.Nil` as its ID, without and with a 365-day look-back, returns the activation's match count (and look-back counts), and the `alert_events` and `alert_rule_runs` row counts do not change. | `internal/alert/dryrun_unsaved_rule_test.go` |

## Decisions

- The entry point itself, `Evaluator.DryRunRule(ctx, compiled, orgID, opts)`, landed with task 3, because the saved-rule `DryRun` calls it after compiling; this commit adds the test that is task 4's own.
- The test also counts `alert_rule_runs`: the other evaluation paths write a run row, and a dry-run must not.

## Gotchas

- The test passed on its first run, since the code was already in place. The database enforces the no-write property: `dryRunTx` is read-only, and `TestDryRunTx_RefusesWrites` shows an `alert_events` insert in it fails with SQLSTATE 25006.

## Quality checks

- `go test ./internal/alert/ -count=1 -v -run TestDryRunRule_UnsavedRuleWritesNoAlertEvents`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/alert/...`: 0 issues.
