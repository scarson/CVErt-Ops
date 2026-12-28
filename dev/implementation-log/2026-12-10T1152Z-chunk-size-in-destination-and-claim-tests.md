# Chunk size in the chunk destination; shared-pacer and early lost-claim tests

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (chunked, paced, resumable Slack delivery)

## What was built

| Change | Files | Description |
|---|---|---|
| Chunk size in the destination | `internal/notify/slack_delivery.go` | `chunkDestination` hashes `format + "\n" + URL + "\n" + strconv.Itoa(slackCVEsPerMessage)`. If the chunk size changes, progress recorded under the old size starts over instead of resuming at a boundary that no longer matches. |
| Shared pacer test | `internal/notify/slack_delivery_test.go` | `TestNewWorker_SharesSlackPacer`: two `NewWorker` results both pace on `slackPacer`. |
| Lost claim before the first chunk | `internal/notify/slack_delivery_test.go` | `TestDeliver_SlackClaimLostBeforeBegin`: the test claims the delivery, returns it to pending with `ResetStuckDeliveries` and claims it again, then calls `deliver` with the stale first claim. `BeginChunkedDelivery` reports the claim lost. Nothing is sent, `chunks_destination` stays NULL, and the row stays `processing` under the second claim with no attempt or error recorded. |
| Test update | `internal/notify/chunk_error_test.go` | `TestChunkDestination` expects the chunk size in the hash input. |

## Key implementation decisions

- **No new seam for the early lost claim.** An in-package test calls `deliver` directly with a claim that is already stale, which reaches `BeginChunkedDelivery` with no hook in the worker.

## Quality checks

- **Tests first:** `TestChunkDestination` failed with the old hash before the change. The two other tests cover code that already exists and passed at once. Break checks showed that they test it: a pacer per Worker fails `TestNewWorker_SharesSlackPacer`, and ignoring `owned = false` from `BeginChunkedDelivery` fails `TestDeliver_SlackClaimLostBeforeBegin` (1 request, want 0). Both breaks were reverted.
- `go test ./internal/notify/ -count=1 -run 'Slack|Pacer|RetryAfter|ChunkError|ChunkDestination|Worker_Retry'`: pass (51 top-level tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
