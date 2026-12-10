# Admin bulk retry leaves a delivery claimed meanwhile alone

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the first codex review of PR 288: admin bulk retry resetting a live claim)

## What was built

| Change | Where |
|---|---|
| `AdminBulkRetryFailed` checks `status = 'failed'` in the outer `UPDATE` as well as in the ID subquery. Under READ COMMITTED the subquery reads its snapshot, while the `UPDATE`, after waiting on a row another transaction changed, re-checks only the outer conditions on the new row version; the subquery's IDs are reused as read. A row that a concurrent retry moved to pending and a worker claimed could therefore be reset, erasing the claim and its chunk progress. | `internal/store/queries/admin_deliveries.sql`, `internal/store/generated/admin_deliveries.sql.go` |

`sqlc generate` rewrote every generated file with LF; only `admin_deliveries.sql.go` had a content change, and the rest were restored.

## Tests

- `TestAdminBulkRetryFailed_LeavesProcessingDelivery`: a delivery processing under a claim with two chunks sent is not touched. It passes with or without the fix (the subquery already filters); it pins the plain case.
- `TestAdminBulkRetryFailed_SkipsDeliveryClaimedMeanwhile`: deterministic concurrency test on two connections. A failed delivery with two chunks sent; a transaction moves it to processing under the claim and holds the row lock; the bulk retry starts in a goroutine; the test waits until `pg_stat_activity` shows the `AdminBulkRetryFailed` statement waiting for a lock in this test's database, then commits. The retry must report 0 rows and leave the row processing under the claim with its two chunks.

## Quality checks

- `go vet ./internal/store/`, `go build ./...`: ok. `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
- **Neither test has run**: Docker's engine answered 500 to every request for the whole session. The concurrency test has not yet been seen to fail without the outer check.
