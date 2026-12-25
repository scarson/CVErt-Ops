# Retention for alert rule runs

> **Date:** 2026-12-25
> **Commits:** on `claude/rule-run-retention`, from `c1592e18`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Cleanup of `alert_rule_runs` | `internal/store/queries/retention.sql`, `internal/store/retention.go`, `internal/retention/runner.go` | A window step like the other instance-wide tables: batches, max runtime, continuation in a later run, one log record with the number deleted |
| Setting | `internal/config/config.go`, `cmd/cvert-ops/main.go`, `docker/compose.prod.yml`, `.env.example` | `RETENTION_ALERT_RULE_RUNS_DAYS`, default 30, -1 for ever; shown by `GET /admin/config` |
| Test helper | `internal/testutil/must.go` | `MustRecordRuleRun` records a run through the store methods and sets its start |

## Key implementation decisions

- **Age counts from `started_at`, whatever the status.** The worker pool ends a job after 10 minutes and the shortest window is a day, so an expired row in status `running` is of a process that stopped, or its outcome could not be written. Keeping such rows would let them grow for ever. Recording the outcome of a deleted run changes no row and returns no error.
- **The candidates are not locked.** Nothing changes `started_at` after the insert, so an expired run cannot become young again between the read and the delete (implementation-pitfalls.md DB-28).
- **The step is instance-wide, not tier-gated.** It therefore also cleans the runs of orgs with `deleted_at` set, which the tier-gated steps leave out.
- **No migration.** `alert_rule_runs_started_at_idx` and the `DELETE` grant are in migration 000016.

## Gotchas discovered

- **Row-level security hides the size of an expired range from the planner.** It takes the policy's `OR` for a filter that 0.5 % of rows pass. With 1,000,000 expired rows it expects about 5,000, fewer than a batch, so it reads the whole expired range through the index and sorts it for every batch, in place of reading the first 10,000 rows in index order. Measured as the app role on PostgreSQL 18: 0.6 s for a batch with 1,000,000 of 2,000,000 rows expired; 0.3 s for the four batches of a day's 33,000 expired rows in a million. The cost matters only for a first cleanup with a long history, and that continues hour by hour.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** `internal/config`, `internal/retention`, `internal/testutil` and `docker` pass in full, and the tests that name the cleanup in `internal/store`, `internal/api` and `cmd/cvert-ops`. The full suites run in CI on the pull request.
