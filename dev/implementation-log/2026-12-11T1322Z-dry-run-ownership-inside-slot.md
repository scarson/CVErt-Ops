# The unsaved dry-run reads watchlist ownership while it holds a dry-run slot

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (pre-merge review of PR 290: the unsaved dry-run ran `ValidateWatchlistsOwnership` before taking a slot, so with both slots busy a request still did database work, and could wait for a pool connection, before its 503 `Retry-After: 1`).

## What was built

| Change | Where |
|---|---|
| `dryRunUnsavedRuleHandler` runs the ownership read, `dsl.Compile` and `DryRunRule` inside the `runDryRun` closure: acquire, ownership, compile, evaluate, release. The checks that read only the request (lookback_days, watchlist_ids[i], logic, DSL validation) and the nil-evaluator check stay before the slot. The response is written after the slot is released. | `internal/api/alert_rules.go` |
| An unowned watchlist returns the sentinel `errWatchlistsNotOwned` from the closure and is answered 422 at `body.watchlist_ids` with the same message as before. A compile error is captured and answered 422 at `body.conditions` as before. An ownership read failure is wrapped and goes through `writeDryRunFailure` (500, logged; a cancelled request is logged at info). | `internal/api/alert_rules.go` |
| `TestDryRun_ConcurrencyLimit`: with both slots held, an unsaved dry-run naming another org's watchlist answers 503 `Retry-After: 1`. The same request with a slot free answers 422 at `body.watchlist_ids`, which shows the 503 means the ownership read did not run. | `internal/api/alert_rules_dry_run_unsaved_test.go` |

## Decisions

- The nil-evaluator 503 ("dry-run not available") is checked before the slot is taken, so an unavailable evaluator never takes a slot or reads the database. When the evaluator is nil, a request naming an unowned watchlist therefore gets that 503 instead of the 422. No test covers a nil evaluator through the router.
- PLAN.md §10.6 and the OpenAPI description list the 422 checks in order and state the 503 for busy slots, but neither says where the slot is taken relative to the ownership check, so neither was changed, and `openapi.json` / `schema.d.ts` need no regeneration.

## Quality checks

- Red first: with both slots held, the cross-org request answered 422 "one or more watchlist_ids not found in this org" instead of 503.
- `go test ./internal/api/ -count=1 -run 'DryRun|AlertRule|Validate|OpenAPI'`: pass.
- `go build ./...`: pass. `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
