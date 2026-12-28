# Delivery test hygiene and Retry-After jitter

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fixes from the pitfall check of the Slack webhook format)

## What was built

| Change | Where |
|---|---|
| Pristine test output: the Slack failure-path tests (stale claim, claim lost before begin, 500, 429, Retry-After beyond the limit, progress-write failure, render error, destination and format changes, replay, attempt budget, slot release) and the json Retry-After tests capture the worker's log with `notify.CaptureLog` and assert the warning each expects (message, delivery id, error text, attempt, `result="sending stopped"` for a lost claim). Shared assertions `assertLogged` and `assertDeliveryFailedLogged`. Tests from before this branch are unchanged. | `internal/notify/slack_worker_test.go`, `slack_delivery_test.go`, `worker_test.go`, `worker_slots_test.go` |
| One claim-retry helper, `(*TestDB).ClaimDeliveryWhenDue(t, ctx, id)`, with the deadline and retry interval of `ClaimUntilDeliveriesAttempted`. It replaces `claimOnlyDelivery` (notify), `claimDeliveryAgain` (store tests) and the loop inside `TestWorker_SlackStaleClaimStopsWithoutResult`. | `internal/testutil/delivery_claims.go` |
| `TestWorker_SlackStaleClaimStopsWithoutResult` no longer claims from inside the receiver's handler goroutine: the receiver holds the first chunk on a channel, the test goroutine resets and reclaims the row, then releases the chunk. `t.Fatalf` from the helper therefore runs on the test goroutine. | `internal/notify/slack_worker_test.go` |
| Retry-After jitter upward only: `retryDelaySeconds(backoff, retryAfter)` gives the backoff, or, when the wait is longer, the wait plus `rand.IntN(max(1, wait/4))` seconds. The one-hour permanent-failure rule still reads the unjittered `StatusError.RetryAfter`. PLAN.md §11.2 `Retry-After` bullet updated. | `internal/notify/worker.go`, `PLAN.md` |
| `TestParseRetryAfter`: a table against a fixed `now` (seconds, spaces, zero, HTTP-date ahead, now and passed, empty, garbage, negative, fraction, seconds and HTTP-date beyond the cap). The HTTP-date case of `TestSend_RetryAfter`, which reads the wall clock, is widened by 2 s each way. | `internal/notify/retry_after_test.go`, `webhook_test.go` |
| `TestWorker_SlackAllChunksAlreadySentCompletes` reaches its state through the store (claim, `BeginChunkedDelivery`, `RecordChunkSent` 1 to 3, `ReleaseDelivery`) instead of a raw `UPDATE`. | `internal/notify/slack_worker_test.go` |

## Key implementation decisions

- **`LogCapture` lives in `export_test.go`** (package `notify`), so the in-package Slack test and the `notify_test` tests use the same type; `Logged` matches a record's level, message and `key=value` attributes as the text handler writes them.
- **The jitter test is statistical but not flaky:** 200 draws from 100 values; all equal has probability 100^-199. Without jitter every draw is equal, so the test failed before the change.
- **`ClaimDeliveryWhenDue` leaves other claimed rows processing.** Each test has its own database clone, and the replaced helpers behaved the same; `claimOnlyDelivery`'s check that exactly one row was claimed is dropped.

## Quality checks

- `go test ./internal/notify/ -count=1`: ok, 168 top-level tests pass; then the changed json Retry-After tests and `TestWorker_FailedDeliveryErrorHidesURLPath` again after `deliverRateLimited` gained log capture: ok.
- `go test ./internal/store/ -count=1 -run 'Deliver|Chunk|Claim|Release'`: ok, 64 top-level tests (adds `TestClaimDeliveryWhenDue_DeliveryAheadOfDatabaseClock`).
- `TestRetryDelaySeconds` failed before the jitter (`gave only map[400:true] over 200 draws`) and passes after.
- No WARN/INFO lines from the Slack tests reach the test output; the remaining ones come from tests written before this branch.
- `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/store/... ./internal/testutil/... ./internal/audit/...`: 0 issues.
