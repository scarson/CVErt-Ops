# Alert fan-out: suspension read under a lock, and renames that cannot deadlock

> **Date:** 2026-12-22
> **Commits:** `5a702234`, `5d4f21ea`, merges `624b1c13` and `68e0b7aa` of `origin/dev`, on `claude/alert-fanout-impl-7f13e9`
> **Plan:** `dev/plans/2026-12-14-alert-fanout-recorded-on-event-plan.md`. The design's section "Decisions made after approval" holds the three decisions below for Sam's review. This entry settles what `2026-12-14T1452Z-alert-fan-out-review-round-1-fixes.md` left open.

## What was built

| Change | Files | Description |
|---|---|---|
| Claim reads the suspension under a share lock | `internal/store/notification_delivery.go`, `internal/store/queries/alert_rules.sql` | `FanOutAlertEvent` runs `GetOrgSuspendedForShare` before `ClaimAlertEventPayload`, which no longer reads `organizations`. A suspend waits for a claim in progress, and a claim waits for an uncommitted suspend |
| Delayed fan-out of an earlier fire | design, `PLAN.md` §11.2, migration 000074's comment, `internal/notify/dispatcher.go` | Documented: the call names the event, so it sends the event's latest fire, once, with its own content |
| Rename lock order | `internal/merge/pipeline.go`, `dev/implementation-pitfalls.md` (feed position entry) | `moveAlertEvents` runs each attempt from a savepoint. If another org has an event under the old ID after the move, it rolls back and locks every org's feed again in lock-key order |

## Key implementation decisions

- **Org row before event row.** This is the order the event writers use after the feed lock, so the claim adds no order of its own. Taking the event row first would also have been free of cycles today, but it would have been the only path with that order.
- **No fire number in the claim.** Limiting a call to its own fire needs `times_fired` returned by `RecordAlertEvent` and passed through `Dispatcher.Fanout`. It would only stop one case: an alert for a fire whose own fan-out was lost, sent after its event resolved, by the delayed call of an earlier fire. No fire is lost, duplicated or sent with another's content without it.
- **Savepoint, not a second lock round.** A transaction-level advisory lock can be released before the end of its transaction only by rolling back to a savepoint set before it. The attempt's moves are undone with it, so the next attempt reads the same state as the first plus the late org.

## Gotchas

- A statement trigger `AFTER UPDATE` on `alert_events` also fires for the event upserts (`ON CONFLICT DO UPDATE`). The rename test's gate is a row trigger on a changed `cve_id` for that reason.

## Quality checks

- Before the fix, a claim held at the event row while the org was suspended returned claimed, with the org suspended and one delivery written. `TestFanOutAlertEvent_SuspendWaitsForClaim` and `TestFanOutAlertEvent_ClaimWaitsForSuspension` failed because neither side waited.
- `TestIngest_RenamesWithLateOrgDoNotDeadlock` failed with SQLSTATE 40P01 before the fix and passed five times in a row after it.
- `TestFanOutAlertEvent_DelayedFanoutAfterReopen` pins existing behavior and passed when written.
- `EXPLAIN (ANALYZE)` of both event upserts on 100,000 events: the supersession update reads by index (`cves_pkey`, `alert_events_cve_id_idx`).
- `go test -p 2 ./internal/alert ./internal/notify ./internal/store ./internal/merge ./internal/api ./internal/worker ./cmd/cvert ./migrations -count=1 -timeout=1500s` at `68e0b7aa`: all eight packages pass (`internal/alert` 455 s, `internal/store` 317 s, `internal/api` 287 s, on a machine shared with other test runs). `golangci-lint run` on `internal`, `cmd` and `migrations`: 0 issues. `sqlc generate` (v1.30.0): no change. The whole-module suite was not run here.
