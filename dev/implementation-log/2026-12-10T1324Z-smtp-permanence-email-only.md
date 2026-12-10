# Delivery errors: SMTP permanence checks apply to email deliveries only

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the second codex review of PR 288: the SMTP string fallback matched webhook errors)

## What was built

| Change | Where |
|---|---|
| `isPermanentDeliveryError(err, channelType)`: the go-mail `SendError` check and the SMTP 5xx string fallback ("550 " to "555 ") run only when `channelType` is `email`. `permanentDeliveryError` and a 429 asking for more than an hour stay permanent for every channel. `deliver` passes `ch.Type`. | `internal/notify/worker.go` |

## Decisions

- The channel type is passed to the classifier instead of `deliverEmail` wrapping SMTP 5xx failures as `permanentDeliveryError` at the source: `ErrorForOrg` passes a `permanentDeliveryError` to org members whole, so wrapping would have shown SMTP server text to org members that is now withheld.

## Gotchas

- Before the fix, `chunk 550 of 600: webhook POST: unexpected status 429` contained `"550 "`, so a retryable webhook failure was failed for good and its Retry-After ignored. Any webhook error text with such a number followed by a space matched too.

## Tests

- `TestIsPermanentDeliveryError_WebhookTextLikeSMTPCode`: chunk 550 of 600 answered 429, chunk 2 of 554 answered 500, and a webhook dial error holding `553 ` are retryable for a webhook channel; `email send: 550 mailbox unavailable` is still permanent for email. It failed before the change on the first and third errors.
- Existing classifier tests (`permanent_error_test.go`, `TestIsPermanentDeliveryError` in `digest_test.go`, `TestStatusError_RetryAfterLimit`) pass the channel type their errors come from and are otherwise unchanged.

## Quality checks

- `go test ./internal/notify/ -count=1`: ok.
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
