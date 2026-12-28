# Per-destination Slack pacer

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` §2.3 (chunked, paced, resumable Slack delivery)

## What was built

| Change | Files | Description |
|---|---|---|
| Destination pacer | `internal/notify/pacer.go` | `destinationPacer.Wait(ctx, destination)` reserves the next send slot for a destination, `max(now, last slot + interval)`, under a mutex, then waits for it outside the mutex through an injected `pacerClock` (`Now`, `SleepUntil`). `systemClock` is the wall clock. `slackPacer` is the one process-wide pacer for Slack messages, 1 per second per destination. |
| Tests | `internal/notify/pacer_test.go` | Slots per destination are an interval apart and another destination is not delayed; a destination idle for longer than the interval gets `now`; destinations whose last slot is an interval old are dropped from the map; a cancelled context ends the wait with `context.Canceled`; `systemClock.SleepUntil` returns at once for a past time and with the context's error when the deadline comes first. |

## Key implementation decisions

- **Slots are reserved, then waited for outside the mutex.** A caller waiting a second for its slot does not block callers for other destinations.
- **A cancelled wait keeps its slot.** Giving the slot back would need a check that no later slot was handed out after it; keeping it only spaces later messages further apart.
- **Expired entries are dropped on every `Wait`.** An entry whose last slot is an interval or more in the past cannot change any slot, so the map holds only destinations used within the last interval, and the scan is over that small set.

## Quality checks

- **Tests first:** the tests failed to build (`newDestinationPacer`, `systemClock` undefined) before `pacer.go` existed.
- `go test ./internal/notify/ -count=1 -run 'Pacer|SystemClock'`: pass (5 tests).
- `golangci-lint run --allow-parallel-runners ./internal/notify/...`: 0 issues.
