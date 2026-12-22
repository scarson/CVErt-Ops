# Weekly digests

> **Date:** 2026-12-22
> **Commits:** `8c85e6b1`..`4d84b363` on `claude/weekly-digests`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`, PR 4

## What was built

| Feature | Files | Description |
|---|---|---|
| Schedule | `internal/notify/digest_schedule.go` | `DigestSchedule.NextAfter`: the first run strictly after an instant, daily or on one weekday, built from the calendar date |
| Storage | migration 000076, `scheduled_reports.sql`, `internal/store/scheduled_report.go` | `frequency` and `weekday` with constraints. An update with a null `next_run_at` keeps the stored one and the schedule it belongs to |
| API | `internal/api/reports.go` | `frequency` and `weekday` on create, PATCH and responses. 409 for a taken name and 422 for a blank one on PATCH |
| Messages | `internal/notify/digest.go`, digest email templates, `slack.go` | `frequency` in the payload, "Weekly Digest" or "Daily Digest" in the email, one text for an empty digest |

## Key implementation decisions

- **An update without a next run keeps the whole stored schedule.** The plan has PATCH pass a null `next_run_at` unless it recalculated. PATCH also writes back every column it read, so a rename made from a read before another PATCH would restore the old schedule beside the other's next run: a daily report due in six days. `UpdateScheduledReport` therefore writes the schedule and `next_run_at` together or not at all.
- **Two PATCHes that both change the schedule are still last-writer-wins.** Each writes a schedule and a next run that belong together.
- **`CreateScheduledReportParams.Frequency` is nullable, and null is daily**, the column's default. The API always passes a value.
- **`DigestTemplateData` carries the empty text**, so the email and Slack take it from one constant, `digestEmptyText`.

## Gotchas discovered

- **A next run derived from the previous one stays wrong after a clock change.** `AddDate(0, 0, 1)` moved a 02:30 New York report to 01:30 for good on 2026-03-08 (pitfall NOTIFY-28). The earlier daylight-saving tests used 14:00, a time every day has.
- **An API test that sends more than a few requests meets the org's rate limit.** Raise it with `tier_overrides`, as `newReportAPI` does.

## Quality checks

- **go build ./..., go vet (changed packages):** clean
- **golangci-lint (notify, api, store, migrations):** 0 issues
- **web type-check:** clean
- **Tests:** the report, digest, Slack, schedule and spec tests of `internal/notify`, `internal/store`, `internal/api`, `internal/apiclient/gen` and `migrations` pass locally. The whole suite runs in CI on the pull request
