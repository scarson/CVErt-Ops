# Delivery retried after a failed database lookup

> **Date:** 2026-12-25
> **Commits:** on `claude/delivery-lookup-retry`, from `41b1d28d`
> **Plan:** none

## What was built

| Feature | Files | Description |
|---|---|---|
| Failed channel lookup | `internal/notify/worker.go` | An error from the channel lookup is recorded by `recordFailure`, the function that records a failed send: one attempt, the same backoff, limit, log record and metrics (channel type `unknown`). A deleted channel still ends the delivery at once |
| Failed name lookup | `internal/notify/worker.go`, `internal/notify/chunked_delivery.go` | An error from the read of the rule, report or organization name is recorded the same way. No message goes out under the general names ("Alert Rule", "Digest Report", "Organization") because of a database error |
| Rule run rows | `internal/alert/evaluator.go` | The realtime, batch and EPSS paths write the `alert_rule_runs` row through `recordRun`, which logs a failed write at Error |
| Runbook | `docs/deployment/runbooks/delivery-failure.md` | What `last_error` says for a deleted channel and for a failed lookup |

## Key implementation decisions

- **A failed lookup counts as an attempt,** although nothing was sent. `release` leaves the attempt count and the recorded error alone, so a lookup that always fails would be repeated for ever, and neither the org nor the operator would see it on the delivery. The other database failures before a send (`BeginChunkedDelivery`, the claim renewal) count too. During an outage few attempts are used up: the claim, or the write that counts the attempt, fails as well, and stuck-delivery recovery returns the delivery with no attempt counted.
- **`lookupError` is never permanent.** For email, `isPermanentDeliveryError` searches the error's text for SMTP codes such as `550 `, which a database error can hold.
- **The org sees only `ErrCauseWithheld`;** the database error is in `last_error`, for the operator.
- **A failed run row is logged at Error,** like the evaluator's other failed writes. It does not fail the evaluation, whose events are committed.

## Gotchas discovered

- **The worker holds a `*store.Store`, not an interface,** so a test cannot wrap the store. The channel lookup is a function field that tests replace, like `renewClaim`. The name lookups are made to fail with a real database error, by renaming the column.

## Quality checks

- **go build ./..., go vet and golangci-lint on the changed packages:** clean
- **Edge cases with tests:** a name lookup that fails after the first Slack message was sent keeps the chunk progress and the heading; a rule with no row is not an error, and its message goes out under the general name; when the lookup and the write of its retry both fail, the delivery stays claimed with no attempt counted, and is sent once after stuck-delivery recovery.
- **Tests:** the worker tests of `internal/notify` and the realtime, batch, EPSS and resolution tests of `internal/alert` pass with `-race`. The full suites run in CI on the pull request.
