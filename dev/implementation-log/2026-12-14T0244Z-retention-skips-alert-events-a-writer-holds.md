# Retention skips alert events a writer holds

> **Date:** 2026-12-14
> **Commits:** `b0c9e4f7` on `claude/atomic-match-recording`
> **Plan:** `dev/plans/2026-12-14-atomic-alert-event-recording.md` (Task 1: retention skips rows a writer holds)

## What was built

| Feature | Files | Description |
|---|---|---|
| Lock-skipping alert event cleanup | `internal/store/queries/retention.sql`, `internal/store/generated/retention.sql.go` | `CleanupAlertEvents` locks the rows its CTE picks with `FOR UPDATE SKIP LOCKED` before the DELETE uses them |
| Contention tests | `internal/store/retention_test.go` | `TestCleanupAlertEvents_SkipsEventHeldByWriter` and `TestCleanupAlertEvents_KeepsEventReopenedAfterSnapshot` |

## Key implementation decisions

- **`FOR UPDATE SKIP LOCKED` in the CTE** — a row a writer holds (for example while reopening it) is skipped by this batch instead of waited on. The retention runner repeats batches and runs, so a row that stays expired is deleted later. Retention therefore waits on no writer's row lock.
- **The age test is re-checked when the CTE locks a row** — under READ COMMITTED, locking a row that a committed transaction updated after the statement's snapshot follows the update to the newest version and re-evaluates the CTE's WHERE on it. A reopened event has a recent `last_fired_at`, fails `last_fired_at < cutoff`, and is left out of `doomed`. Without the lock, the DELETE re-checks only `ae.id = doomed.id` on the new version and deletes the reopened event.
- **Tests run cleanup as `cvert_ops_app`** (`db.AppStore`), the role the retention worker connects as, so they also show that role may take the row locks (`FOR UPDATE` needs UPDATE privilege and the UPDATE side of the RLS policy).

## Gotchas discovered

- **Forcing the snapshot race needs a gate inside the statement** — the test creates a statement-level `BEFORE DELETE` trigger whose function calls `pg_advisory_xact_lock` on a key the test holds. The trigger fires after the statement's snapshot is taken and before any row is read, so `WaitForLockWait` on the text `DELETE FROM alert_events ae USING doomed` marks the point where the reopen can commit between snapshot and first read. No sleeps.
- **Cleanup ordering in the gated test** — a `t.Cleanup` registered after the goroutine starts rolls back the gate transaction and then waits for the goroutine, so a failing test never leaves the cleanup statement running; it runs before the trigger is dropped.

## Quality checks

- **Red:** on the original query, `SkipsEventHeldByWriter` failed with `cleanup alert_events: timeout: context deadline exceeded` (cleanup waited on the writer's lock) and `KeepsEventReopenedAfterSnapshot` failed with `deleted = 1, want 0` and the reopened event gone.
- **golangci-lint (`./internal/store/...`):** 0 issues.
- **Tests:** `go test ./internal/store -run TestCleanup -count=1` passes (17 tests, including the unchanged `TestCleanupAlertEvents_OrgFilter` and `TestCleanupAlertEvents_AgesFromLastFire`); `go test ./internal/store ./internal/retention -count=1` passes. Full suite not run.
