# Slack delivery: the claim is renewed right before each chunk is sent

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the second codex review of PR 288: nothing checked ownership between the pacing grant and the send)

## What was built

| Change | Where |
|---|---|
| `RenewDeliveryClaim` (`:execrows`, `withBypassTx`): `UPDATE ... SET updated_at = now()` fenced on `status = 'processing'` and `last_attempted_at = claimed_at`, like the other writes under a claim. | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` |
| `deliverSlack` renews the claim after the pacer grants a chunk's slot and before `Send`. Refused: `errClaimLost`, so no send and no result written. Database error: `chunk N of M: renew claim: ...`, retried under the §11.2 rules; nothing was sent, so the retry sends no duplicate. | `internal/notify/slack_delivery.go` |
| Each chunk is sent through `sendChunk`, with `context.WithTimeout(ctx, webhookClientTimeout)`, so a request cannot outlive the claim even from a client without a timeout. | `internal/notify/slack_delivery.go` |
| `Worker.renewClaim` holds the store method, replaced only by tests (like `recordChunkSent`). | `internal/notify/worker.go` |
| PLAN.md §11.3 fencing bullet: the renewal before each send, the per-chunk deadline, and the renewal-to-send gap that remains. | `PLAN.md` |

## Decisions

- The renewal runs on every chunk, the first included: the first chunk's pacing wait can also be followed by a stall.
- The worker's error text wraps the cause as `renew claim: %w`, as progress writes wrap theirs as `record progress: %w`; org members read `chunk N of M: ` and the withheld-cause text.

## Gotchas

- The pacer's `granted` callback runs under the pacer's mutex. The test hook `AfterSlackGrant` blocks there while the test goroutine resets and reclaims the row; that is safe only because each test worker has its own pacer and the hook does not ask it for a slot.
- The window is narrowed, not closed: a stall between the renewal and the request longer than the stuck threshold can still let two claims send one chunk. PLAN.md says so.

## Tests

- Store: `TestRenewDeliveryClaim_RefreshesUpdatedAtUnderCurrentClaim` (refused for a stale claim with `updated_at` left aged; owned for the current claim, `updated_at` refreshed, nothing else changed, a 30-minute stuck reset leaves it processing). `renew` added to `fencedDeliveryWrites`, so `TestFencedDeliveryWrites_StaleClaim` and `_NotProcessing` cover it.
- Worker: `TestWorker_SlackClaimLostAfterSlotGrantSendsNothing` (after the pacer grants chunk 2's slot, the test resets and reclaims the row; only chunk 1 reaches the receiver, no result over the new claim), `TestWorker_SlackClaimRenewalFailureRetriesUnsentChunk` (renewal before chunk 2 fails; chunk 2 not posted, retry sends 2 and 3 once each), `TestWorker_SlackChunkRequestHasDeadline` (a client with no timeout; every chunk's request context has a deadline within 10 s). All three failed before the change for the expected reason (chunk 2 sent; chunks 2 and 3 sent; no deadline).

## Quality checks

- `go test ./internal/store/ -count=1 -run 'Renew|Orphan|Deliver|Release|Claim'`: ok.
- `go test ./internal/notify/ -count=1`: ok.
- `go build ./...`: ok. `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/store/...`: 0 issues.
