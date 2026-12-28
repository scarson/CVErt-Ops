# Delivery claim review fixes

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (fencing of the worker's writes, chunk progress)

## What was built

| Fix | Files | Description |
|---|---|---|
| Backoff cannot wrap | `internal/store/notification_delivery.go` | `RetryDelivery` clamps the backoff to `[0, math.MaxInt32]` before the int32 conversion. `Worker.backoffSeconds` has no cap, and `NOTIFY_MAX_ATTEMPTS` and `NOTIFY_BACKOFF_BASE_SECONDS` have no upper limit, so a large backoff wrapped negative and scheduled the retry about 68 years in the past, that is, at once. |
| Claim token written explicitly | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` | `MarkDeliveriesProcessing` sets `last_attempted_at = sqlc.arg(claimed_at)`, the value the claim SELECT returned (every row of one claim has the same one). The fence no longer relies on `now()` being equal in the two statements. |
| Empty destination refused | `internal/store/notification_delivery.go` | `BeginChunkedDelivery` and `RecordChunkSent` return an error for an empty destination. |
| Worker log text | `internal/notify/worker.go` | owned = false also means a result was already recorded under the claim or the row was deleted, so the warning is "delivery no longer processing under this claim; result not recorded". |
| Migration directive | `migrations/000068_delivery_chunks_sent.up.sql`, `.down.sql` | `-- migrate:no-transaction` as the first line of both files. |
| Test structure | `internal/store/notification_delivery_test.go` | The loops in `TestFencedDeliveryWrites_StaleClaim` and `_NotProcessing` run as sequential `t.Run` subtests (they share one database, and each step resets or claims every delivery in it). |

## Key implementation decisions

- **What `-- migrate:no-transaction` means here:** no Go code reads it, and golang-migrate does not interpret it. Both runners (`cmd/cvert-ops` `openMigrateDB` and `internal/testutil` `migrateTemplate`) use the postgres driver with `MultiStatementEnabled` and the simple protocol, so every statement of every file runs in its own autocommit. The line marks files that depend on that; 000029 and 000058, which also add a constraint `NOT VALID` and validate it in a separate statement, carry it. `dev/implementation-pitfalls.md` says golang-migrate wraps each file in `BEGIN`/`COMMIT` by default; that does not describe this runner.
- **Negative backoff clamps to 0** as well, so the conversion cannot wrap in either direction. A negative backoff already meant "send at once", so the behaviour is unchanged.

## Quality checks

- **Tests first:** `TestRetryDelivery_BackoffAboveInt32Range` failed with send_after -2147483639 s from now; `TestChunkedDelivery_RejectsEmptyDestination` failed with nil errors. Both pass after the fixes. `TestClaimPendingDeliveries_ClaimedAtIsStoredAttemptTime` passes with the explicit claim token.
- **Tests:** `go test ./migrations/ -count=1` pass; `go test ./internal/store/ -count=1 -run 'Deliver|Claim|Replay|Stuck|Chunk|Admin'` pass (66 top-level tests); `go test ./internal/notify/ -count=1 -run 'Worker|Dispatcher|Fanout'` pass (40); `go build ./...` OK.
- **golangci-lint** (`./internal/store/... ./internal/notify/... ./migrations/...`): 0 issues.
