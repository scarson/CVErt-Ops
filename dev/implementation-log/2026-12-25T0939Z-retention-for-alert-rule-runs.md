# Retention for alert rule runs

> **Date:** 2026-12-25
> **Commits:** on `claude/rule-run-retention`, from `c1592e18`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Cleanup of `alert_rule_runs` | `internal/store/queries/retention.sql`, `internal/store/retention.go`, `internal/retention/runner.go` | A window step like the other instance-wide tables: batches, max runtime, continuation in a later run, one log record with the number deleted |
| Setting | `internal/config/config.go`, `cmd/cvert-ops/main.go`, `docker/compose.prod.yml`, `.env.example` | `RETENTION_ALERT_RULE_RUNS_DAYS`, default 30, -1 for ever |
| `GET /admin/config` shows every retention setting | `internal/api/admin_system.go` | Adds this one, `RETENTION_SECURITY_EVENTS_DAYS`, `RETENTION_WATCHLIST_ITEMS_DAYS`, `RETENTION_MAX_RUNTIME_SECONDS` and `AI_LOG_RETENTION_DAYS`. A test walks the config struct, so a retention setting that the endpoint leaves out, or one that is neither a number nor a switch, fails it |
| PLAN.md §21.2 | `PLAN.md` | Rows for `alert_rule_runs` and for `mfa_challenges`, which a periodic task cleans every hour outside the retention job |
| Test helper | `internal/testutil/must.go` | `MustRecordRuleRun` records a run through the store methods and sets its start |

## Key implementation decisions

- **Age counts from `started_at`, whatever the status.** The worker pool ends a job after 10 minutes and the shortest window is a day, so an expired row in status `running` is of a process that stopped, or its outcome could not be written. Keeping such rows would let them grow for ever. Recording the outcome of a deleted run changes no row and returns no error.
- **The candidates are not locked.** Nothing changes `started_at` after the insert, so an expired run cannot become young again between the read and the delete (implementation-pitfalls.md DB-28).
- **The step is instance-wide, not tier-gated.** It therefore also cleans the runs of orgs with `deleted_at` set, which the tier-gated steps leave out.
- **No migration.** `alert_rule_runs_started_at_idx` and the `DELETE` grant are in migration 000016.

## Gotchas discovered

- **Row-level security hides the size of an expired range from the planner.** It takes the policy's `OR` for a filter that 0.5 % of rows pass. With 1,000,000 expired rows it expects about 5,000, fewer than a batch. Unless the rows lie on disk almost in the order of `started_at`, it then reads the whole expired range through the index and sorts it for every batch. Vacuumed space that is used again breaks that order. The time a batch takes grows with the backlog, and a batch longer than `DB_STATEMENT_TIMEOUT_MS` (14 s) fails: the runner logs the error and leaves the table to the next day's cleanup, which would fail in the same way.
- **`LIMIT (SELECT $2)` avoids it.** The planner cannot see the limit, assumes a tenth of the rows, and reads the index in order up to the limit. Measured as the app role on PostgreSQL 18 with 1,000,000 of 2,000,000 rows expired: 0.04 s a batch in place of about 0.3 s, 4.6 s for the whole backlog in place of 31.9 s.
- **The other cleanups are unchanged.** `audit_log` has the same plan, but its index starts with `org_id`, so the subquery changes nothing there. `feed_fetch_log` has no row-level security: its candidates come from the index in order, but it finds the rows to delete with a scan of the whole table (0.4 s a batch at 2,000,000 rows), and the subquery makes that slightly slower.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Tests:** `internal/config`, `internal/retention`, `internal/testutil` and `docker` pass in full, and the tests that name the cleanup in `internal/store`, `internal/api` and `cmd/cvert-ops`. The full suites run in CI on the pull request.
