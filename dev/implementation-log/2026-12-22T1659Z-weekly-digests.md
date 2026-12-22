# Weekly digests

> **Date:** 2026-12-22
> **Commits:** `8c85e6b1`..`7ddd77da` on `claude/weekly-digests`
> **Plan:** `dev/plans/2026-12-22-teams-channels-and-digests-plan.md`, PR 4

## What was built

| Feature | Files | Description |
|---|---|---|
| Schedule | `internal/notify/digest_schedule.go` | `DigestSchedule.NextAfter`: the first run strictly after an instant, daily or on one weekday, built from the calendar date |
| Storage | migration 000076, `scheduled_reports.sql`, `internal/store/scheduled_report.go` | `frequency` and `weekday` with constraints. `UpdateScheduledReport` takes an edit callback and holds the report's row lock from the read to the write |
| API | `internal/api/reports.go` | `frequency` and `weekday` on create, PATCH and responses. 409 for a taken name and 422 for a blank one on PATCH. Only IANA time zones, and no fraction of a second in the time |
| Messages | `internal/notify/digest.go`, digest email templates, `message_content.go` | `frequency` in the payload, "Weekly Digest" or "Daily Digest" in the email, one text for an empty digest |

## Key implementation decisions

- **PATCH edits the report under its row lock**, the pattern of `UpdateSSOConnection`. The plan had PATCH pass a null `next_run_at` unless it recalculated, which stops a rename from undoing a digest run but not two PATCHes from losing each other's fields. The callback applies the sent fields, checks the weekday against the stored frequency and reads the present time, so all three belong to the same moment. It does no I/O. PATCH locks only the report, and a digest run locks the report and then its organization, so they cannot deadlock.
- **Fields that do not depend on the stored report are checked before the transaction.** A PATCH with an invalid field therefore answers 422 even when the report does not exist.
- **`ValidDigestTimezone` decides which time zones a report can have.** `time.LoadLocation` also takes `Local`, `localtime`, `posixrules`, `Factory`, `./UTC` and, on some hosts, `posix/` and `right/` copies. A blank zone means UTC on create, and the API description makes the field optional. PATCH refuses blank.
- **`CreateScheduledReportParams.Frequency` is nullable, and null is daily**, the column's default. The API always passes a value.
- **`DigestTemplateData` carries the empty text**, and the Slack and Teams renderers read it through `parseMessageContent`, so all three take it from one constant, `digestEmptyText`.

## Gotchas discovered

- **A next run derived from the previous one stays wrong after a clock change.** `AddDate(0, 0, 1)` moved a 02:30 New York report to 01:30 for good on 2026-03-08 (pitfall NOTIFY-28). The earlier daylight-saving tests used 14:00, a time every day has.
- **A report time with a fraction of a second could stop the digests of other organizations.** `time.Parse` accepts `23:59:59.9999999`, Postgres rounds it to `24:00:00`, and the schedule cannot parse that. The report's run then fails on every tick and stays the earliest due. A tick runs ten reports for all organizations, so ten such reports leave no run for anyone else. The API refuses fractions.
- **An API test can hold two requests at a row lock, not more:** the test pool has no connections left for a third.
- **An API test that sends more than a few requests meets the org's rate limit.** Raise it with `tier_overrides`, as `newReportAPI` does.

## Quality checks

- **go build ./..., go vet (changed packages):** clean
- **golangci-lint (notify, api, store, migrations):** 0 issues
- **web type-check:** clean
- **Tests:** the report, digest, Slack, schedule and spec tests of `internal/notify`, `internal/store`, `internal/api`, `internal/apiclient/gen` and `migrations` pass locally. The whole suite runs in CI on the pull request
