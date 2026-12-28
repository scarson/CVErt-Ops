# Delivery claim fenced writes and chunk progress

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (per-chunk results and fencing of the worker's writes)

## What was built

| Feature | Files | Description |
|---|---|---|
| Claim time on claimed deliveries | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` | `ClaimPendingDeliveries` returns `now()::timestamptz AS claimed_at`. `ClaimedDelivery` (still an alias of the generated row) gains `ClaimedAt`, equal to the `last_attempted_at` that `MarkDeliveriesProcessing` writes in the same transaction. |
| Fenced terminal writes | same files | `CompleteDelivery`, `RetryDelivery` and `ExhaustDelivery` take the `ClaimedDelivery` and return `(owned bool, err error)`. Each adds `AND status = 'processing' AND last_attempted_at = claimed_at` and is `:execrows`; owned is false when no row matched. |
| `BeginChunkedDelivery(ctx, claim, destination) (alreadySent, owned, err)` | same files | One fenced UPDATE: keeps `chunks_sent` when `chunks_destination IS NOT DISTINCT FROM destination`, else 0; stores the destination; refreshes `updated_at`; `RETURNING chunks_sent`. No row gives owned = false. |
| `RecordChunkSent(ctx, claim, destination, sent) (owned, err)` | same files | Fenced UPDATE setting `chunks_sent = sent` and `updated_at = now()` only when `chunks_destination = destination` and `chunks_sent = sent - 1`. A chunk number below 1 is an error. |
| Progress resets | `internal/store/queries/notification_deliveries.sql`, `internal/store/queries/admin_deliveries.sql` | `ReplayDelivery`, `AdminRetryDelivery` and `AdminBulkRetryFailed` set `chunks_sent = 0, chunks_destination = NULL`. `RetryDelivery` and `ResetStuckDeliveries` keep progress. |
| Worker call sites | `internal/notify/worker.go` | Passes the claimed row to the three terminal writes. When a write reports owned = false the worker logs at Warn "delivery claimed by another worker; result not recorded" with the delivery id, the result it would have written and its claim time. Metrics are recorded as before: they count the send this worker made. No chunked sending yet. |

## Key implementation decisions

- **Claim time from the claim SELECT, not `RETURNING` on the mark.** `now()` is the transaction timestamp, so the SELECT's `claimed_at` and the mark's `last_attempted_at` are the same value while both run in the `withBypassTx` of `ClaimPendingDeliveries`. This keeps `ClaimedDelivery` a plain alias with no merge step. `TestClaimPendingDeliveries_ClaimedAtIsStoredAttemptTime` fails if the two ever diverge.
- **The writes take `ClaimedDelivery` itself** rather than a separate claim type: the worker already holds the row, and no conversion is needed at call sites.
- **Named sqlc parameters** (`sqlc.arg`, `sqlc.narg`) in the rewritten queries, because sqlc refuses a query that mixes them with `$n`. `RetryDeliveryParams.Column2` became `BackoffSeconds int32`.
- **The fence explanation sits on `CompleteDelivery`**, and the other fenced queries refer to it: sqlc copies the comments after `-- name:` into the Go doc, while a comment block before `-- name:` becomes the doc of the next query.

## Gotchas discovered

- `testutil.ClaimUntilDeliveriesAttempted` stops once no delivery has `last_attempted_at IS NULL`, so it cannot wait for a delivery that is claimed a second time. The new tests use `claimDeliveryAgain`, which repeats the claim until the given delivery is returned.

## Quality checks

- **Break-tests:** removing the claim fence from `CompleteDelivery`, `RetryDelivery` or `RecordChunkSent`, the restart in `BeginChunkedDelivery`, the `updated_at` refresh in `RecordChunkSent`, or the reset in `ReplayDelivery` (in the generated SQL) each made the new tests fail; the replay break failed on the `notification_deliveries_chunks_sent_destination` CHECK. Restored, and `sqlc generate` reproduces the committed generated file.
- **Tests:** `go test ./internal/store/ -count=1 -run 'Deliver|Claim|Replay|Stuck|Chunk|Admin'` pass (64 top-level tests); `go test ./internal/notify/ -count=1 -run 'Worker|Dispatcher|Fanout'` pass (40); `go test ./internal/api/ -count=1 -run Deliver` pass (20); `go build ./...` OK. The new store tests failed to compile before the store changes (the methods took a `uuid.UUID`).
- **golangci-lint** (`./internal/store/... ./internal/notify/... ./migrations/...`): 0 issues.
