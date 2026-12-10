# One org cannot stall delivery for every org: slot release and Slack attempt budget

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fixes from the security review of the Slack webhook format)

## What was built

The security review found that the delivery worker's claim loop waited on the per-org semaphore for each claimed row in turn (`sem <- struct{}{}`), and a chunked Slack delivery could hold a slot for minutes: chunks × (up to the 10 s client timeout + at least 1 s pacing), with `updated_at` refreshed per chunk so stuck-delivery recovery never ended it. An org admin with a receiver that answers just inside the timeout and a rule matching a few hundred CVEs could fill the org's 5 slots; the org's next claimed row then held the claim loop for every org, and the stuck-reset ticker that shares its `select`. PLAN.md §11.2 requires a slow endpoint not to monopolise workers at other orgs' expense.

| Change | Where |
|---|---|
| `ReleaseDelivery(ctx, claim, delaySeconds) (owned, err)`: back to `pending`, `batch_open = false`, `send_after = now() + delay`, fenced on the claim like the other worker writes; `attempt_count`, `last_error`, `last_error_for_org` and chunk progress unchanged; delay clamped to `[0, MaxInt32]` | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` |
| The claim loop tries the org's slot without waiting (`select` / `default`). With every slot in use the claimed row is released, due in `orgSlotWaitSeconds` (5), and the loop continues. Applies to every channel type. | `internal/notify/worker.go` `runClaim` |
| `deliverSlack` starts no chunk after the attempt's first once the attempt has run for `slackAttemptBudget` (30 s), read on the pacer's injected clock, and returns `*attemptBudgetUsedError`. `deliver` releases the row due at once; no metric counts it. | `internal/notify/slack_delivery.go`, `internal/notify/worker.go` |
| `Worker.release` writes the release and logs it (Debug for a slot release, Info for the attempt budget); a release whose claim was lost logs the claim-lost warning with `result=released`. | `internal/notify/worker.go` |
| Test hooks: `StartClaim` (one claim tick without waiting for the deliveries), `WaitForDeliveries`, `CaptureLog` / `LogCapture.Logged` | `internal/notify/export_test.go` |
| PLAN.md §11.2 per-org concurrency and Slack pacing bullets, §11.3 chunking (attempt time budget, resume, fencing) | `PLAN.md` |

## Key implementation decisions

- **The release keeps `last_attempted_at` as the claim's time.** It is the claim token; a slot release therefore shows a `last_attempted_at` for a delivery that was not sent. The next claim overwrites it.
- **Slot releases log at Debug.** A saturated org can have up to `NOTIFY_CLAIM_BATCH_SIZE` (default 50) rows released per 5 s tick; Info would flood the log. The attempt-budget release logs at Info: it means a receiver is slow enough that a delivery could not finish in 30 s.
- **The budget is read on the pacer's clock** (`w.pacer.clock`), so the test steps that clock 20 s per pacing wait instead of sleeping.
- **Release writes use the detached context** in the claim loop, so a shutdown between the claim and the release does not leave the row processing until stuck-delivery recovery.

## Gotchas

- `testutil.ClaimUntilDeliveriesAttempted` counts a released row as attempted (`last_attempted_at` is set), so tests that check a released row call `RunOnce` again through `retryNow`, not `runClaimUntilAttempted`.
- Under the blocking code the slot test did not hang: `plainHTTPClient`'s 5 s timeout ended the held request. The test uses a client with a 20 s timeout, so the held request ends only when the test releases it.
- No existing worker test relied on the blocking acquire: the whole notify package passed unchanged.

## Quality checks

- `go test ./internal/store/ -count=1 -run 'Deliver|Chunk|Claim|Release'`: ok (63 top-level tests pass), including the new `TestReleaseDelivery_KeepsProgressAttemptsAndError`, `TestReleaseDelivery_NegativeDelayIsNow` and the `release` case of `TestFencedDeliveryWrites_StaleClaim` / `_NotProcessing`.
- `go test ./internal/notify/ -count=1`: ok, including the new `TestWorker_SlackAttemptBudgetReleasesDelivery` and `TestWorker_OrgWithoutFreeSlotDoesNotHoldClaimTick`. Both failed before the change (`messages sent = [1 2 3], want [1 2]`; second delivery `processing`, not released).
- `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/store/...`: 0 issues.
