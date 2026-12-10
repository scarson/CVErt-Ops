# Slack chunk request deadline set before the claim renewal

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the final codex review of PR 288: a worker that stalled after a successful claim renewal could still start a fresh request after its claim was reset)

## What was built

| Change | Where |
|---|---|
| `sendChunk` is replaced by `renewAndSendChunk`, which creates the chunk's request context with its deadline before renewing the claim and sends with that context. If the context is already done after the renewal, it returns `request not sent: <cause>` without sending; `deliverSlack` wraps that in a `*chunkError`, so the attempt fails as a retryable error naming the chunk. A refused renewal still returns `errClaimLost`, and a failed renewal keeps its `renew claim: ...` text. | `internal/notify/slack_delivery.go` |
| `Worker.chunkTimeout`, set to `webhookClientTimeout` by `NewWorker` and replaced only by tests, so a test can wait past a chunk's deadline without waiting 10 seconds. | `internal/notify/worker.go` |
| Test hooks `AfterClaimRenewal` (runs a function after a confirmed renewal, before the send) and `SetChunkRequestTimeout`. | `internal/notify/export_test.go` |
| PLAN.md §11.3 fencing bullet: the deadline is counted from before the renewal; the sentence that said the renewal-to-request gap remained open is removed. | `PLAN.md` |

## Decisions

- The renewal itself runs on the outer context, not the chunk's request context, so a slow renewal is not cut short by the request deadline. The request still ends at most `webhookClientTimeout` after the renewal began, which is below the 40-second minimum stuck threshold (`minStuckThreshold`), so a worker whose claim could have been reset finds its deadline passed.
- The explicit `sendCtx.Err()` check before `Send` makes the outcome independent of how `http.Client.Do` treats an expired context: nothing is sent with a spent deadline.
- The attempt time budget and pacing waits are unchanged.

## Gotchas

- The worker's failure write after the unsent chunk is a fenced `RetryDelivery`; under the new claim it changes no row and the worker logs the claim-lost warning with `result=retry`.
- The test uses a 1-second chunk timeout and a 1.1-second real sleep, not tens of milliseconds: chunk 1's renewal and send must also fit within the shortened deadline on a loaded Docker host.

## Tests

- `TestWorker_SlackClaimLostAfterRenewalSendsNothing`: the worker stalls after chunk 2's renewal past the chunk deadline while the test resets and reclaims the delivery. The receiver gets only chunk 1; the worker logs `chunk 2 of 3: request not sent: context deadline exceeded` and the claim-lost warning; the row stays `processing` under the second claim with `attempt_count` 0, `chunks_sent` 1 and no error. Before the fix it failed with `messages sent = [1 2], want [1]`.

## Quality checks

- `go test ./internal/notify/ -count=1 -run 'TestWorker_SlackClaimLostAfterRenewalSendsNothing'`: failed before the fix (chunk 2 sent), passed after.
- `go test ./internal/notify/ -count=1`: ok (185 top-level tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
- `go build ./...`: ok.
