# Dry-run final-review cleanups: clock read before the queries, docs that match the endpoints

> **Date:** 2026-12-11
> **Branch:** `claude/dry-run-lookback`
> **Plan:** `dev/plans/2026-12-10-dry-run-lookback-plan.md` (final review fixes).

## What was built

| Change | Where |
|---|---|
| `DryRunRule` reads the evaluator's clock once, before the dry-run transaction, when a look-back is asked for, and passes it to `dryRunLookback`, which no longer reads the clock. The look-back window therefore ends at the time of the request, not after the whole-corpus query, which can run for up to 10 seconds. | `internal/alert/evaluator.go`, `internal/alert/lookback.go` |
| `TestDryRunRule_ReadsClockBeforeQueries`: another transaction holds an exclusive lock on `cves`, so the dry-run's candidate query waits; the test requires the clock to be read while the query waits, and read exactly once. | `internal/alert/dryrun_lookback_test.go` |
| The `HasWatchlist` comment says the watchlist subquery reads `watchlist_items`, so it needs `app.org_id` set to the rule's org, or RLS bypass. | `internal/alert/dsl/types.go` |
| The `alert_rules.go` ABOUTME header names the dry-runs of saved and unsaved rules. | `internal/api/alert_rules.go` |
| NOTIFY-4 (dry-run writing to `alert_events`) names what the code does: a read-only transaction (`store.OrgReadOnlyTx`) in which Postgres refuses writes with SQLSTATE 25006, guarded by `TestDryRunTx_RefusesWrites`. | `dev/implementation-pitfalls.md` |
| The client and MCP server design's API-facts row for dry-run states both endpoints, `lookback_days` and the `lookback` block, the server-wide limit of 2 with 503 and `Retry-After: 1`, the 10-second 503 `urn:cvert:error:dry_run_time_limit`, the watch-scoped key's 403, and the 10-sample limit. The `dry_run_rule` result said "up to 20 sample CVE IDs"; the server returns at most 10, so it now says that. | `dev/plans/2026-11-13-api-client-cli-and-mcp-server-design.md` |

## Decisions

- The design doc's retry rule (section 5.5, connection failure: the `rules dry-run` POST changes nothing and is retried once) is still true, so it was not changed. The facts row says that under section 5.5 as written a dry-run 503 is reported at once (exit 7); the design proposes no retry for it and none was added.
- No CLI command or MCP tool was added for the unsaved dry-run or `lookback_days`; the row says the design proposes none.

## Gotchas

- An ordering test needs the dry-run's query to wait. Holding `LOCK TABLE cves IN ACCESS EXCLUSIVE MODE` in another transaction, as `TestDryRunRule_StatementTimeoutIsTheTimeLimit` does, makes the wait deterministic. Before the fix the test failed with the dry-run returning its time-limit error without having read the clock.

## Quality checks

- Red first: `TestDryRunRule_ReadsClockBeforeQueries` failed (the dry-run returned `dry-run exceeded its time limit` without reading its clock).
- `go test ./internal/alert/ -count=1 -run 'DryRun|Lookback'`: pass (52.3 s).
- `go build ./...`; `golangci-lint run --allow-parallel-runners ./internal/alert/... ./internal/api/...`: 0 issues.
