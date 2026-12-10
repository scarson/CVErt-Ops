# One-hour limit on Retry-After

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (chunked, paced, resumable Slack delivery: on HTTP 429, retry no earlier than `Retry-After`)

## What was built

| Change | Files | Description |
|---|---|---|
| Limit | `internal/notify/webhook.go` | `maxRetryAfter = time.Hour`. `StatusError.retryAfterBeyondLimit()` is true when a 429 asked for longer. Its `Error()` then reads `webhook POST: unexpected status 429; receiver asked to retry after <n>s, longer than the 1h limit` (seconds rounded up). |
| Fail, not park | `internal/notify/worker.go` | `isPermanentDeliveryError` treats a `*StatusError` beyond the limit as permanent, so `deliver` exhausts the delivery on that attempt. For Slack the `chunkError` wrapper keeps the chunk prefix. The text passes through `ErrorForOrg` unchanged, because it is the receiver's own answer. |
| Parse cap | `internal/notify/webhook.go` | `maxRetryAfterSeconds` is renamed `retryAfterCapSeconds` (still `math.MaxInt32`). It now only keeps a parsed wait within int32 seconds and the `time.Duration` from overflowing. A capped wait is far beyond the limit either way. |
| Tests | `internal/notify/retry_after_test.go`, `internal/notify/worker_test.go`, `internal/notify/slack_worker_test.go` | `TestStatusError_RetryAfterLimit`: at the limit (retryable, plain text), beyond it, a fraction beyond it rounding up, and a chunk beyond it (permanent, text, passes `ErrorForOrg`). `TestWorker_RetryAfterSetsBackoff` now covers 600s and 3600s (pending, backoff exactly the wait). `TestWorker_RetryAfterBeyondLimitFailsDelivery`: json, 7200s, so the delivery is failed after 1 attempt with the text for admins and org. `TestWorker_SlackRetryAfterBeyondLimitFailsDelivery`: the same for chunk 2 of 3, with `chunks_sent = 1` kept. |

## Key implementation decisions

- **Decision (coordinator): a wait over one hour fails the delivery.** A receiver answering `Retry-After: 2147483647` would otherwise leave the delivery pending for decades. Replay and admin retry act only on failed deliveries, so they could not recover it. A failed delivery can be replayed. Waits up to one hour keep "retry no earlier than `Retry-After`".
- **The limit is in the error type, not in `Send`.** `Send` still returns a plain `*StatusError` with the full wait. The channel test endpoint reports the same text. The worker decides what is permanent, as it does for config and SMTP errors.
- **Exactly one hour is retried;** only a longer wait fails.

## Quality checks

- **Tests first:** the new tests failed before the change (`isPermanentDeliveryError = false`, status `pending`, plain 429 text).
- `go test ./internal/notify/ -count=1 -run 'TestStatusError_RetryAfterLimit|RetryAfterBeyondLimit|TestWorker_RetryAfterSetsBackoff|TestSend_RetryAfter|TestRetryAfterSeconds'`: pass.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
