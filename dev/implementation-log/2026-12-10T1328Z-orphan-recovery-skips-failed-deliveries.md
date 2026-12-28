# Orphaned-event recovery: a failed or cancelled delivery shows the fan-out ran

> **Date:** 2026-12-10
> **Branch:** `claude/slack-webhook-format-517324`
> **Plan:** `dev/plans/2026-12-10-slack-webhook-format-plan.md` (fix from the second codex review of PR 288: recovery fanned out events whose only delivery had failed)

## What was built

| Change | Where |
|---|---|
| `OrphanedAlertEvents` counts a delivery with status `failed` or `cancelled`, as well as `pending`, `processing` and `succeeded`, as evidence that the event's fan-out ran. Query and store doc comments say why. | `internal/store/queries/notification_deliveries.sql`, `internal/store/notification_delivery.go` |

## Decisions

The finding was checked against the intent before changing anything:

- The Phase 3a design (`dev/plans/2026-02-28-phase-3a-notification-delivery-design.md`, Architecture): the evaluator writes `alert_events`, then calls `Fanout` in a second transaction, so "an alert_event can exist without delivery rows if Fanout fails; the orphaned-event recovery scan corrects this within 5 minutes". Recovery exists for a lost fan-out.
- Commit c5a01045 (reopen a resolved event) moved the scan to `last_fired_at` "so delivery recovery covers a reopen whose fan-out was lost"; commit 0688a038 gave resolutions their own kind so they "cannot hide a lost alert". Neither mentions re-sending failed deliveries.
- PLAN.md §11.2 sends failed deliveries to manual replay and admin retry: a `Retry-After` over 1 hour fails the delivery at once "instead of leaving it pending where replay and admin retry cannot reach it; a replay or admin retry sends it again". The DLQ replay rule (§11.2) resets `attempt_count` and rate-limits replays to 10 per org per hour, a limit recovery's re-fan-out bypassed every 5 minutes.
- PLAN.md does not describe the scan itself, so it is unchanged.

## Gotchas

- With `failed` missing from the list, an event whose delivery failed (exhausted attempts, a render error, a 429 asking for more than an hour) was fanned out again by every recovery tick, 5 minutes apart; a Slack channel could receive chunks it had already accepted, and a receiver that keeps failing was retried with no limit.
- The status list now names all five statuses the table's CHECK allows. It is kept explicit rather than dropped, so a status added later must be considered here.
- The scan's known limitation is unchanged and now covers failed deliveries too: the check is per (rule, org), so any delivery of the rule created within a minute before the event's last fire hides a truly orphaned event of another CVE.

## Tests

- `TestOrphanedAlertEvents_FailedOrCancelledDeliveryIsNotOrphan`: an event whose delivery was exhausted to `failed`, and one whose delivery is `cancelled`, are not returned; an event with no delivery is. It failed before the change on both the failed and the cancelled event.

## Quality checks

- `go test ./internal/store/ -count=1 -run 'Renew|Orphan|Deliver|Release|Claim' -v`: ok, 69 top-level tests passed.
- `go test ./internal/notify/ -count=1 -run Recovery`: ok (2 tests).
- `go build ./...`: ok. `golangci-lint run --allow-parallel-runners ./internal/store/...`: 0 issues.
