# Watchlists and failed runs of scheduled reports

> **Date:** 2026-12-22
> **Branch:** `claude/report-watchlists`
> **Spec:** PLAN.md §12.1; `dev/plans/2026-12-22-spa-admin-pages-design.md` §7.3

## What was built

| Feature | Files | Description |
|---|---|---|
| Watchlists in the report form | `web/src/components/reports/ReportForm.vue`, `web/src/components/watchlist/WatchlistPicker.vue` | The picker of the alert rule form, shared, with the texts as slots. An edit sends `watchlist_ids` only when the selection changed |
| Watchlists on the report's page | `ReportDetailView.vue`, `web/src/components/watchlist/WatchlistLinks.vue` | Linked names, deleted ones marked, and what a report does whose watchlists were all deleted |
| Deleted watchlists in the digest | `internal/notify/digest*.go`, `CountDeletedWatchlists` | One line in email, Slack and Teams, `deleted_watchlists` in the JSON payload |
| Last failure of a report | migration 000077, `internal/store/scheduled_report.go`, `internal/api/reports.go` | Time and cause (`timeout`, `schedule`, `internal`) as `last_failure`, cleared by the next completed run, shown on the page and in the list |
| Retry of a changed report | `internal/notify/digest_retry.go`, `NextDueReport` | A change of the report ends its wait, and it runs after every other due report |

## Key implementation decisions

- **The failure is tied to the report's version.** It is written after the run was rolled back, only if `updated_at` is still that of the failed run, so a run by another worker or an edit in between is not marked as failed.
- **The wait is tied to `updated_at` too.** A tick skips a waiting report only while it is unchanged. The query orders changed ones last, because a client that edits failing reports over and over could otherwise fill each tick's 10 places.
- **A change does not clear the failure or restart the count.** Only a completed run shows that the report works.
- **The form reads the report before it replaces the watchlists.** The PATCH replaces the whole list. If it was changed elsewhere, the form says so once, as the alert rule form does.
- **The picker loads the watchlists again when a selection is refused**, so the one that was deleted meanwhile shows as deleted and can be cleared.
- **The mark in the list stands with the name.** At 375 px the table scrolls and the status column is out of view.

## What the review added

- **After "changed elsewhere", the form takes over the report it read.** It compared the next save with the values it was opened with, so selecting the earlier watchlists again counted as no change, and Save closed the form without saving.
- **The form's own change is not called one made elsewhere** when its answer was lost and the report, loaded again, shows it.
- **Nothing is sent after the form was left** while it was still reading the report, such as by a change of the organization.
- **A report that never ran covers the time since it was created**, and its page says that in place of "since the last run".
- **The refusal of a watchlist names no API field.** The rule form and the report form show it as the server words it. The status and the location are unchanged.

## Gotchas discovered

- `TestScheduledReportFrequencyMigrationRoundTrip` reads reports through the store at an earlier schema version. A column that the store selects breaks it, so it migrates up before it reads.

## Quality checks

- **golangci-lint** (`internal/api`, `internal/notify`, `internal/store`, `migrations`): 0 issues. `go build ./...`, `go vet` of these packages: clean.
- **Go tests** (real Postgres): the report, digest and migration tests, the OpenAPI guards, and `cmd/cvert`, `internal/mcpserver`, `internal/apiclient` in full: pass.
- **Web:** lint, type-check, full Vitest (2417): pass.
- **Browser:** the served SPA against the real API and worker: create, edit, a refused selection, a change made elsewhere, a failed run and its repair at the next tick, as owner and viewer, at 1280 and 375 px, light and dark.
