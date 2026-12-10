# Honour Retry-After on a webhook 429

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (chunked, paced, resumable Slack delivery: on HTTP 429, retry no earlier than `Retry-After`)

## What was built

| Change | Files | Description |
|---|---|---|
| Retry-After on `StatusError` | `internal/notify/webhook.go` | `StatusError.RetryAfter time.Duration`, set by `Send` when the receiver answers 429 with a `Retry-After` header. `parseRetryAfter(value, now)` reads delta-seconds or an HTTP-date (relative to now). Empty, unparseable or negative values, and dates already passed, give 0. A wait above `maxRetryAfterSeconds` (`math.MaxInt32`, the longest backoff `RetryDelivery` stores) is cut to it. |
| Retry no earlier than asked | `internal/notify/worker.go` | In `deliver`'s retry path the backoff is `max(computed backoff, retryAfterSeconds(sendErr))`. `retryAfterSeconds` finds a `*StatusError` with `errors.As` and rounds its wait up to whole seconds. This applies to every webhook delivery, json included. |
| Tests | `internal/notify/webhook_test.go`, `internal/notify/retry_after_test.go`, `internal/notify/worker_test.go` | `TestSend_RetryAfter`: seconds, zero, HTTP-date, passed HTTP-date, absent, garbage, negative, fraction, a value too large for int64, and a 503 with the header (ignored). `TestRetryAfterSeconds`: rounding up, a wrapped status error, no wait, another error. `TestWorker_RetryAfterSetsBackoff`: a 429 with `Retry-After: 600` and a 1s backoff base gives `send_after - updated_at` of exactly 600s. |

## Key implementation decisions

- **Only a 429 sets `RetryAfter`.** The plan asks for 429 handling, and Slack rate limits with 429. A 503 with `Retry-After` keeps the ordinary backoff.
- **Delta-seconds must be all digits** (RFC 9110 §10.2.3), so `-5`, `+5` and `1.5` are ignored rather than half-read.
- **The error text is unchanged** (`webhook POST: unexpected status 429`), so `last_error`, `last_error_for_org` and the channel test endpoint report the same text as before.

## Quality checks

- **Tests first:** `TestSend_RetryAfter` failed to build (no `RetryAfter` field); `TestWorker_RetryAfterSetsBackoff` failed with `backoff = 1.000s, want 600s` before the worker change.
- `go test ./internal/notify/ -count=1 -run 'TestSend_|TestRetryAfterSeconds|TestWorker_RetryAfterSetsBackoff|TestWorker_BackoffSeconds|TestErrorForOrg'`: pass (16 tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
