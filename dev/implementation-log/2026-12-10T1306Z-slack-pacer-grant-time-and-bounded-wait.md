# Slack pacer: grants at the actual time, and no wait past the attempt budget

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fixes from the first codex review of PR 288: the pacing wait outliving the stuck-delivery threshold, and late-waking callers sending together)

## What was built

| Change | Where |
|---|---|
| `destinationPacer.Wait(ctx, destination, deadline)` grants a slot at the clock's reading when the caller asks, under the mutex, only when that reading is at least an interval after the destination's previous grant. A caller whose slot is not free sleeps outside the mutex until the slot time and asks again. Reserved future slots are gone, so two callers that wake late cannot both be granted: the second finds the first's grant and sleeps again. Waiters are not served in arrival order. | `internal/notify/pacer.go` |
| `Wait` never sleeps past `deadline`: when the next slot is after it, it grants nothing and returns `*slotAfterDeadlineError` with how far off the slot is (0 when the slot is free but the reading is already past the deadline). | `internal/notify/pacer.go` |
| `deliverSlack` passes `attempt start + slackAttemptBudget` as the deadline for every chunk, the first included. A refusal ends the attempt with `*attemptBudgetUsedError`, whose `delaySeconds` is the wait rounded up, at least 1; the worker's fenced `ReleaseDelivery` uses it, so the row is not claimed again before the slot it could not have. The `k > alreadySent` guard (every attempt sends one chunk) is removed: an attempt sends no chunk only when other messages to its URL take every slot until the budget ends. | `internal/notify/slack_delivery.go`, `internal/notify/worker.go` |
| `NewWorker` panics when `StuckThreshold` is set below `minStuckThreshold` = `slackAttemptBudget + webhookClientTimeout` (40 s). The production client's 10 s timeout is now the constant `webhookClientTimeout`. `StuckThreshold` has no environment setting, so only a caller's bug reaches the panic. | `internal/notify/worker.go`, `internal/notify/client.go` |
| PLAN.md §11.2 Slack pacing and §11.3 attempt budget describe the grant rule, the bounded wait, the release delay and the 40 s bound. | `PLAN.md` |

## Decisions

- The race codex reported: a delivery waiting in `Wait` refreshed nothing in `updated_at`, so a wait longer than the stuck threshold let recovery hand the row to another claim while the first worker still POSTed before its fenced write noticed. With every wait bounded by the attempt deadline, an attempt ends within the budget plus one client timeout, and `NewWorker` keeps the threshold at or above that.
- The minimum threshold has no margin for the database writes before the first chunk and after the last; at the default 2 minutes there is 80 s of margin. Only a test or a caller's bug can set the threshold near 40 s.
- The pacer gained a `granted` callback field, nil in production, so tests can read the time of each grant. The worker already has a test-only function field (`recordChunkSent`).

## Tests

- Fake clocks shared by both test packages are in `internal/notify/pacer_fakes_test.go`: `SteppingClock` (time moves only in waits, by an optional step) and `ManualClock` (waits block until the test advances the clock; `AwaitSleepers` and `Sleeping` let a test wait for a blocked waiter without sleeping). They replace `recordingClock`, `fixedPacerClock`, `steppingPacerClock` and `leapingPacerClock`, which returned from waits without moving time and would loop forever under the grant rule.
- Pacer unit tests: grants per destination, grant after idle, pruning, `LateWakersAreSpaced` (three waiters woken together five seconds late are granted a second apart on the clock's reading), slot after deadline refused without sleeping, free slot after deadline refused, a waiter that loses the slot and whose next slot is past its deadline is refused. A mutation of `Wait` back to granting at the slot time after one sleep failed `LateWakersAreSpaced`.
- `TestNewWorker_RefusesStuckThresholdBelowSlackAttempt`.
- Worker tests: `TestWorker_SlackAttemptBudgetReleasesDelivery` updated (slots for two chunks within the budget, the third's after it; released due 1 s later). `TestWorker_SlackAttemptAlwaysSendsOneChunk` is replaced by `TestWorker_SlackSlotAfterBudgetSendsNothing` (interval of a minute, the URL's slot just taken: nothing sent, no wait, released due 60 s later with attempt_count 0; once the clock reaches the slot the next claim sends chunk 1). `TestWorker_SlackClaimLostWhileWaitingForSlotSendsNothing` is the regression test for the race: the first chunk blocks on a `ManualClock`, the test resets the row and claims it again, then moves the clock three minutes on; the first worker sends nothing and logs `result=released`. `TestWorker_SlackPacesMessagesPerDestination` now uses a `ManualClock` and the grant record: the other URL's message is sent before the clock moves, and the shared URL's six grants are a second apart.

## Quality checks

- `go test ./internal/notify/ -count=1 -run 'TestDestinationPacer|TestSystemClock|TestNewWorker'`: ok, 12 tests.
- `go test ./internal/notify/ -count=1`: **the database tests did not run.** Docker Desktop's engine answered every request with `500 Internal Server Error` (`docker version`, `docker ps`, testcontainers `docker info`) for the whole session; 66 tests failed at container start, none for another reason. The worker-level Slack tests above are written but not yet run.
- `golangci-lint run --allow-parallel-runners ./internal/notify/... ./internal/api/... ./internal/store/...`: 0 issues. `go vet` and `go build ./...`: ok.
